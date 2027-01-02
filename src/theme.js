// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  // Apply the color scheme before first paint. Only explicit choices are saved.
  const key = 'tsr.appearance';
  const system = matchMedia('(prefers-color-scheme: dark)');
  const valid = value => value === 'dark' || value === 'light' ? value : null;
  let choice = null;
  try { choice = valid(localStorage.getItem(key)); } catch { /* Storage is optional. */ }
  const root = document.documentElement;
  const buttons = [];

  function apply() {
    const theme = choice || (system.matches ? 'dark' : 'light');
    const changed = theme !== root.dataset.theme;
    root.dataset.theme = theme;
    for (const button of buttons) button.setAttribute('aria-pressed', String(button.value === theme));
    const color = document.querySelector('meta[name="theme-color"]');
    if (color) color.content = getComputedStyle(root).getPropertyValue('--bg').trim();
    if (changed) document.dispatchEvent(new Event('tsr-theme-change'));
  }
  apply();
  system.addEventListener('change', apply);
  addEventListener('storage', event => {
    if (event.key !== key && event.key !== null) return;
    choice = valid(event.newValue);
    apply();
  });

  function mount() {
    const group = document.querySelector('.theme-switch');
    if (!group) return;
    group.setAttribute('role', 'group');
    group.setAttribute('aria-label', 'Appearance');
    const icons = {
      light: '<circle cx="12" cy="12" r="4.25"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M5 5l1.6 1.6M17.4 17.4L19 19M19 5l-1.6 1.6M6.6 17.4L5 19"/>',
      dark: '<path d="M21.4 13.1A9.5 9.5 0 1 1 10.9 2.6a8 8 0 0 0 10.5 10.5Z"/>'
    };
    for (const [mode, shape] of Object.entries(icons)) {
      const button = document.createElement('button');
      button.type = 'button';
      button.value = mode;
      button.title = mode === 'dark' ? 'Dark mode' : 'Light mode';
      button.setAttribute('aria-label', button.title);
      button.innerHTML = '<svg aria-hidden="true" viewBox="0 0 24 24">' + shape + '</svg>';
      button.addEventListener('click', () => {
        choice = mode;
        apply();
        try { localStorage.setItem(key, mode); } catch { /* Keep this page usable without storage. */ }
      });
      buttons.push(button);
      group.append(button);
    }
    apply();
    group.hidden = false;
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount, { once: true });
  else mount();
})();
