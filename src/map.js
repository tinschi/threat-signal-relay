// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  const G = globalThis.TSRGeo, R = globalThis.TSRReports;
  const $ = id => document.getElementById(id);
  const number = n => n.toLocaleString('en-US');
  const view = $('map-view'), list = $('countries');
  function clear() {
    view.replaceChildren();
    list.replaceChildren();
    $('coverage').textContent = $('map-origin').textContent = '';
    view.onkeydown = view.onpointerdown = view.onpointermove = null;
    view.onlostpointercapture = view.onpointercancel = view.onpointerup = null;
    $('zoom-in').onclick = $('zoom-out').onclick = $('zoom-reset').onclick = null;
  }

  function show(s, demo, database) {
    const visible = demo || !!database;
    $('geo-panels').hidden = !visible;
    $('map-hint').hidden = visible || !s.total;
    if (!visible) return;
    const { countries, identified, located } = s.map;
    const caption = R.coverage(s);
    $('coverage').textContent = caption;
    $('map-origin').textContent = demo ? 'Fictional demo locations' : 'Approximate · MaxMind';
    $('map-origin').title = (demo ? 'Synthetic locations' : R.attribution) + ' · Boundaries by Natural Earth';
    $('map-empty').hidden = !!located;
    view.innerHTML = R.mapSvg(s);
    const svg = view.firstElementChild;
    const dots = [...svg.querySelectorAll('circle')];
    const { width, height } = svg.viewBox.baseVal;
    let zoom = 1, x = 0, y = 0, drag = null, focus = '';
    function move(nextX, nextY, scale) {
      zoom = Math.max(1, Math.min(8, scale));
      x = Math.max(0, Math.min(width - width / zoom, nextX));
      y = Math.max(0, Math.min(height - height / zoom, nextY));
      svg.setAttribute('viewBox', [x, y, width / zoom, height / zoom].join(' '));
      view.classList.toggle('zoomed', zoom > 1);
      $('zoom-in').disabled = zoom === 8;
      $('zoom-out').disabled = zoom === 1;
    }
    function scale(factor) {
      const z = Math.max(1, Math.min(8, zoom * factor));
      const shift = (1 / zoom - 1 / z) / 2;
      move(x + width * shift, y + height * shift, z);
      for (const dot of dots) {
        dot.dataset.initial ||= dot.getAttribute('r');
        dot.setAttribute('r', Number(dot.dataset.initial) / Math.sqrt(z));
      }
    }
    function highlight(code) {
      focus = code;
      for (const button of list.querySelectorAll('button')) button.setAttribute('aria-pressed', button.dataset.code === code);
      for (const dot of dots) dot.classList.toggle('dim', !!code && !dot.dataset.codes.split(' ').includes(code));
      $('coverage').textContent = code ? 'Highlighting cells for ' + G.countryName(code) : caption;
    }
    $('zoom-in').onclick = () => scale(2);
    $('zoom-out').onclick = () => scale(.5);
    $('zoom-reset').onclick = () => { highlight(''); scale(1 / zoom); };
    view.onkeydown = e => {
      if (e.key === '+' || e.key === '=') scale(2);
      else if (e.key === '-') scale(.5);
      else if (e.key === 'Home' || e.key === 'Escape') $('zoom-reset').click();
      else if (e.key.startsWith('Arrow')) move(x + (e.key === 'ArrowLeft' ? -80 : e.key === 'ArrowRight' ? 80 : 0) / zoom,
        y + (e.key === 'ArrowUp' ? -60 : e.key === 'ArrowDown' ? 60 : 0) / zoom, zoom);
      else return;
      e.preventDefault();
    };
    view.onpointerdown = e => {
      if (zoom === 1 || !e.isPrimary || e.button !== 0) return;
      view.setPointerCapture(e.pointerId);
      drag = { startX: e.clientX, startY: e.clientY, x, y };
    };
    view.onpointermove = e => {
      if (drag) {
        const ratio = width / view.clientWidth / zoom;
        move(drag.x + (drag.startX - e.clientX) * ratio, drag.y + (drag.startY - e.clientY) * ratio, zoom);
      }
    };
    view.onlostpointercapture = view.onpointercancel = view.onpointerup = () => { drag = null; };
    move(0, 0, 1);
    list.replaceChildren();
    for (const [code, n] of countries) {
      const row = document.createElement('button');
      row.dataset.code = code;
      row.setAttribute('aria-pressed', 'false');
      row.title = 'Highlight cells for ' + G.countryName(code);
      row.innerHTML = `<span></span><i class="rail"><i style="width:${100 * n / countries[0][1]}%"></i></i><b>${number(n)}</b>`;
      row.firstElementChild.textContent = G.countryName(code);
      row.disabled = !dots.some(dot => dot.dataset.codes.split(' ').includes(code));
      row.onclick = () => highlight(focus === code ? '' : code);
      list.append(row);
    }
    const note = document.createElement('small');
    note.textContent = identified ? number(identified) + ' events with a known country' : 'No countries in this selection.';
    list.append(note);
  }
  globalThis.TSRMap = { clear, show };
})();
