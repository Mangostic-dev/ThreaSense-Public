(() => {
  // Modals must live outside the content stacking context, otherwise the
  // Bootstrap backdrop renders above them and they become dim and unclickable.
  document.querySelectorAll('.modal').forEach((modal) => {
    if (modal.parentElement !== document.body) document.body.appendChild(modal);
  });

  const first = document.querySelector('form input:not([type="hidden"]):not([disabled]), form select:not([disabled]), form textarea:not([disabled])');
  if (first && window.matchMedia('(min-width: 576px)').matches && !document.getElementById('cmdk')) {
    try { first.focus(); } catch {}
  }

  const root = document.documentElement;
  const saved = localStorage.getItem('ts-theme');
  if (saved) root.setAttribute('data-theme', saved);

  const applyChartTheme = () => {
    if (!window.Chart) return;
    const dark = root.getAttribute('data-theme') === 'dark';
    // Read the live design tokens so light and dark stay in sync with the CSS.
    const styles = getComputedStyle(root);
    const read = (name, fallback) => (styles.getPropertyValue(name) || '').trim() || fallback;
    const text = read('--ts-muted', dark ? '#95a89f' : '#5b6259');
    const grid = dark ? 'rgba(149,168,159,.15)' : read('--ts-border', '#e5e1d7');
    Chart.defaults.color = text;
    Chart.defaults.borderColor = grid;
    Chart.defaults.font.family = '"Instrument Sans", "Segoe UI", system-ui, sans-serif';
    Object.values(Chart.instances || {}).forEach((chart) => {
      if (!chart || !chart.options) return;
      const legend = chart.options.plugins && chart.options.plugins.legend;
      if (legend && legend.labels) legend.labels.color = text;
      Object.values(chart.options.scales || {}).forEach((scale) => {
        scale.ticks = Object.assign({}, scale.ticks, { color: text });
        scale.grid = Object.assign({}, scale.grid, { color: grid });
        scale.border = Object.assign({}, scale.border, { color: grid });
      });
      // 'none' skips the redraw animation so toggling the theme never blanks
      // the canvas while Chart.js re-lays-out.
      try { chart.update('none'); } catch {}
    });
  };

  applyChartTheme();

  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      localStorage.setItem('ts-theme', next);
      applyChartTheme();
      document.dispatchEvent(new CustomEvent('ts:themechange', { detail: { theme: next } }));
    });
  });

  document.querySelectorAll('[data-count]').forEach((el) => {
    const target = Number(el.getAttribute('data-count') || 0);
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      el.textContent = String(target);
      return;
    }
    const dur = 700;
    const t0 = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / dur);
      el.textContent = String(Math.round(target * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });

  const cmdk = document.getElementById('cmdk');
  const cmdkInput = document.getElementById('cmdk-input');
  const cmdkList = document.getElementById('cmdk-list');
  const openCmdk = () => {
    if (!cmdk) return;
    cmdk.classList.add('open');
    cmdkInput.value = '';
    renderPages('');
    setTimeout(() => cmdkInput.focus(), 20);
  };
  const closeCmdk = () => cmdk && cmdk.classList.remove('open');
  document.querySelectorAll('[data-open-cmdk]').forEach((b) => b.addEventListener('click', openCmdk));
  cmdk && cmdk.addEventListener('click', (e) => { if (e.target === cmdk) closeCmdk(); });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      cmdk && cmdk.classList.contains('open') ? closeCmdk() : openCmdk();
    }
    if (e.key === 'Escape') closeCmdk();
  });

  const pagesEl = document.getElementById('ts-pages');
  let pages = window.TS_PAGES || [];
  if (!pages.length && pagesEl) {
    try { pages = JSON.parse(pagesEl.dataset.pages || '[]'); } catch { pages = []; }
  }
  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  const item = (href, title, hint) =>
    `<a class="ts-cmdk-item" href="${esc(href)}"><span>${esc(title)}</span><span class="ts-cmdk-k">${esc(hint || '')}</span></a>`;

  const renderPages = (q) => {
    const needle = (q || '').toLowerCase();
    const hits = pages.filter((p) => p.title.toLowerCase().includes(needle) || (p.hint || '').toLowerCase().includes(needle));
    cmdkList.innerHTML = `<div class="px-3 pt-2 pb-1 small text-muted">Pages</div>` +
      (hits.map((p) => item(p.url, p.title, p.hint)).join('') || '<div class="p-3 text-muted">No matches</div>');
  };

  let t = null;
  cmdkInput && cmdkInput.addEventListener('input', () => {
    const q = cmdkInput.value.trim();
    renderPages(q);
    clearTimeout(t);
    if (q.length < 2) return;
    t = setTimeout(async () => {
      try {
        const res = await fetch(`/api/search?q=${encodeURIComponent(q)}`);
        const data = await res.json();
        let html = cmdkList.innerHTML;
        if (data.incidents && data.incidents.length) {
          html += `<div class="px-3 pt-2 pb-1 small text-muted">Incidents</div>` +
            data.incidents.map((i) => item(i.url, `${i.blotter} · ${i.type}`, i.status)).join('');
        }
        if (data.residents && data.residents.length) {
          html += `<div class="px-3 pt-2 pb-1 small text-muted">Residents</div>` +
            data.residents.map((r) => item(r.url, r.name, r.purok || '')).join('');
        }
        cmdkList.innerHTML = html;
      } catch {}
    }, 180);
  });

  document.querySelectorAll('[data-suggest="resident"]').forEach((input) => {
    const wrap = document.createElement('div');
    wrap.style.position = 'relative';
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const box = document.createElement('div');
    box.className = 'suggest-box d-none';
    wrap.appendChild(box);
    let st = null;
    input.addEventListener('input', () => {
      const q = input.value.trim();
      clearTimeout(st);
      if (q.length < 2) { box.classList.add('d-none'); return; }
      st = setTimeout(async () => {
        try {
          const res = await fetch(`/api/residents/suggest?q=${encodeURIComponent(q)}`);
          const rows = await res.json();
          if (!rows.length) { box.classList.add('d-none'); return; }
          box.innerHTML = rows.map((r) => `<button type="button" data-name="${esc(r.name)}" data-age="${r.age ?? ''}">${esc(r.name)} <span class="text-muted small">${esc(r.purok || '')}${r.age != null ? ` · ${esc(r.age)} yrs` : ''}</span></button>`).join('');
          box.classList.remove('d-none');
        } catch {}
      }, 160);
    });
    box.addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (!b) return;
      input.value = b.getAttribute('data-name');
      const ageInput = document.querySelector(`[name="${input.name}_age"]`);
      if (ageInput) ageInput.value = b.getAttribute('data-age') || '';
      box.classList.add('d-none');
    });
    document.addEventListener('click', (e) => { if (!wrap.contains(e.target)) box.classList.add('d-none'); });
  });

  // ---------- Help modals (severity guide) ----------
  const openHelpModal = (trigger) => {
    if (!window.bootstrap || !bootstrap.Modal) return;
    const target = document.querySelector(trigger.getAttribute('data-ts-help'));
    if (!target) return;
    bootstrap.Modal.getOrCreateInstance(target, { backdrop: true, keyboard: true }).show();
  };

  document.addEventListener('click', (event) => {
    const trigger = event.target.closest('[data-ts-help]');
    if (!trigger) return;
    event.preventDefault();
    openHelpModal(trigger);
  });

  // Clicking the dimmed area (or anywhere outside the dialog) dismisses the guide.
  document.addEventListener('click', (event) => {
    if (!window.bootstrap || !bootstrap.Modal) return;
    const isBackdrop = event.target.classList && event.target.classList.contains('modal-backdrop');
    const isModalShell = event.target.classList && event.target.classList.contains('modal');
    if (!isBackdrop && !isModalShell) return;
    const modal = isBackdrop ? document.querySelector('.modal.show') : event.target;
    if (!modal) return;
    const inst = bootstrap.Modal.getInstance(modal);
    if (inst) inst.hide();
  });

  // Picking a severity card fills the form select, then closes the guide.
  document.addEventListener('click', (event) => {
    const pick = event.target.closest('[data-sev-value]');
    if (!pick) return;
    const select = document.getElementById('severitySelect') || document.querySelector('select[name="severity"]');
    if (select) {
      select.value = pick.getAttribute('data-sev-value');
      select.dispatchEvent(new Event('change', { bubbles: true }));
      select.focus();
    }
    const modal = pick.closest('.modal');
    if (modal && window.bootstrap && bootstrap.Modal) {
      const inst = bootstrap.Modal.getInstance(modal);
      if (inst) inst.hide();
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    const pick = event.target.closest && event.target.closest('[data-sev-value]');
    if (!pick) return;
    event.preventDefault();
    pick.click();
  });
})();
