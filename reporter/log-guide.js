// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  function markChapter() {
    for (const link of document.querySelectorAll('nav a')) {
      if (link.hash === (location.hash || '#start')) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    }
  }
  window.addEventListener('hashchange', markChapter);
  markChapter();

  for (const block of document.querySelectorAll('pre[data-copy]')) {
    const code = block.querySelector('code');
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Copy';
    button.setAttribute('aria-live', 'polite');
    let timer;
    button.onclick = async () => {
      clearTimeout(timer);
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = 'Copied';
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = 'Selected · copy manually';
      }
      timer = setTimeout(() => { button.textContent = 'Copy'; }, 3000);
    };
    block.append(button);
  }
})();
