// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const el = (name, text) => {
    const node = document.createElement(name);
    node.textContent = text;
    return node;
  };
  const nav = $('nav'), menu = document.querySelector('.menu');
  menu.hidden = false;
  function expand(open) {
    menu.setAttribute('aria-expanded', open);
    nav.classList.toggle('open', open);
  }
  menu.onclick = () => expand(!nav.classList.contains('open'));
  nav.onclick = () => expand(false);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && nav.classList.contains('open')) { expand(false); menu.focus(); }
  });
  function buttons(id, select) {
    const options = $(id).querySelectorAll('button');
    for (const option of options) option.onclick = () => {
      for (const item of options) item.setAttribute('aria-pressed', item === option);
      select(option.value);
    };
  }
  let minimum = 2;
  const time = secs => [Math.floor(secs / 60), secs % 60].map(n => String(n).padStart(2, '0')).join(':');
  function replay() {
    const key = $('case').value;
    const steps = window.tsrReplay[minimum][key], last = steps.at(-1);
    const metrics = [['WAN handshakes',last.handshakes],['Scan ports',last.ports],
                     ['Matched failures',last.logins],['Eligible blocks',last.blocks]];
    $('metrics').replaceChildren(...metrics.map(([label, count]) => {
      const dt = el('div', label);
      dt.prepend(el('b', count));
      return dt;
    }));
    $('timeline').replaceChildren(...steps.map(step => {
      const text = step.abuse.state === 'ready' ? step.abuse.title :
        step.dshield.state === 'ready' ? 'Eligible firewall block' :
        step.logins === 2 ? 'Two login failures' :
        step.packets ? step.dshield.title : step.abuse.title;
      const item = el('li', text);
      item.prepend(el('b', time(step.elapsed)));
      item.dataset.pass = step.abuse.state === 'ready' || step.dshield.state === 'ready';
      return item;
    }));
    for (const name of ['abuse', 'dshield']) {
      const count = name === 'abuse' ? 'reports' : 'packets';
      const first = steps.find(row => row[count] > 0) || last;
      const record = first[name];
      const box = $(name);
      box.dataset.state = record.state;
      box.querySelector('h3').textContent = record.title;
      const categories = record.categories?.length ? ' Categories ' + record.categories.join(', ') + '.' : '';
      box.querySelector('p').textContent = record.detail + categories;
    }
  }
  buttons('threshold', value => { minimum = Number(value); replay(); });
  $('case').onchange = replay;
  replay();

  let reset;
  const copy = $('copy'), commands = $('commands');
  buttons('paths', value => {
    $('log-guide').href = 'log-guide.html' + (value === 'demo' ? '' : '#' + value);
    commands.textContent = 'docker compose' + (value === 'folder' ? ' --profile sources' : '') +
      ' up -d --build' + (value === 'demo' ? '' : '\ndocker compose run --rm setup web');
    for (const tip of $('tips').children) tip.hidden = tip.id !== value + '-tip';
    copy.textContent = 'Copy commands';
  });
  copy.onclick = async () => {
    clearTimeout(reset);
    try {
      await navigator.clipboard.writeText(commands.textContent);
      copy.textContent = 'Copied ✓';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(commands);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      copy.textContent = 'Selected · copy manually';
    }
    reset = setTimeout(() => { copy.textContent = 'Copy commands'; }, 3000);
  };
  const captions = {
    setup: 'The reporter finds three synthetic inputs. You still verify the WAN before saving.',
    overview: 'Offline workspace with 2,037 synthetic events and fictional locations.',
    builder: 'The Grafana export controls with the optional LCARS (Alpha) palette selected.',
    lcars: 'The standalone LCARS (Alpha) report with the same simulated firewall activity.'
  };
  function showShot(key) {
    const light = document.documentElement.dataset.theme === 'light' && key !== 'lcars';
    $('zoom').href = $('shot').src = key + (light ? '-light.png' : '.png');
    $('shot').alt = $('caption').textContent = captions[key];
  }
  const syncShot = () => showShot($('gallery').querySelector('[aria-pressed=true]').value);
  buttons('gallery', showShot);
  document.addEventListener('tsr-theme-change', syncShot);
  syncShot();
})();
