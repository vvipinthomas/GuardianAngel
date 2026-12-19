// Design-system page: builds the Day/Night samples, colour swatches and the live WCAG contrast table
// from the tokens in /tokens.css. Same-origin script, no inline code (strict CSP).
(() => {
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  // Resolve a token to rgb() in a given theme by rendering a probe inside a themed region.
  const host = el('div'); host.setAttribute('aria-hidden', 'true'); host.hidden = true; document.body.append(host);
  const probes = {};
  for (const t of ['light', 'dark']) { const p = el('div'); p.dataset.theme = t; host.append(p); probes[t] = p; }
  const rgb = (token, theme) => {
    const d = el('i'); probes[theme].append(d); d.style.color = `var(--${token})`;
    const v = getComputedStyle(d).color; d.remove();
    const m = v.match(/[\d.]+/g).map(Number); return m.slice(0, 3);
  };
  const hex = (c) => '#' + c.map((x) => Math.round(x).toString(16).padStart(2, '0')).join('').toUpperCase();
  const lum = (c) => { const [r, g, b] = c.map((v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

  // ---- Day / Night sample panels ----
  for (const panel of document.querySelectorAll('[data-sample]')) {
    const t = panel.dataset.theme;
    panel.innerHTML = `<div class="ds-label"><span>${t === 'light' ? 'Day' : 'Night'}</span><span class="chip ${t === 'light' ? 'halo' : 'watch'}">${t === 'light' ? 'data-theme="light"' : 'data-theme="dark"'}</span></div>
      <div class="grid g2"><div class="card stat halo"><div class="v">7</div><div class="l">open findings</div></div><div class="card stat"><div class="v">12</div><div class="l">fixed &amp; verified</div></div></div>
      <div class="card"><div class="card-head"><h3>claims-portal</h3><span class="chip ok">patch ready</span></div>
      <div class="row"><span class="chip sev sev-critical">critical</span><span class="chip sev sev-high">high</span><span class="chip sev sev-medium">medium</span><span class="chip sev sev-low">low</span></div>
      <label class="f mt">Search findings<input placeholder="package, rule or file"></label>
      <div class="row mt"><button class="btn primary" type="button">Open pull request</button><button class="btn" type="button">View evidence</button><button class="btn ghost" type="button">Dismiss</button></div></div>`;
  }

  // ---- swatches ----
  const GROUPS = [
    ['Surfaces', ['bg', 'surface', 'surface-2', 'surface-3', 'line', 'line-strong']],
    ['Text', ['ink', 'ink-2', 'ink-3']],
    ['Brand', ['watch', 'watch-hover', 'watch-soft', 'halo', 'halo-bright', 'halo-soft', 'night', 'night-2']],
    ['Status & severity', ['ok', 'ok-soft', 'sev-critical', 'sev-critical-soft', 'sev-high', 'sev-high-soft', 'sev-medium', 'sev-medium-soft', 'sev-low', 'sev-low-soft', 'chart-1']],
  ];
  const sw = document.getElementById('swatches');
  for (const [name, tokens] of GROUPS) {
    const g = el('div', 'ds-group'); g.append(el('h3', '', name)); const grid = el('div', 'ds-grid');
    for (const tk of tokens) {
      const card = el('div', 'ds-sw'); const chips = el('div', 'chips');
      for (const t of ['light', 'dark']) { const s = el('span'); s.dataset.theme = t; s.style.background = `var(--${tk})`; chips.append(s); }
      const meta = el('div', 'meta'); meta.append(el('b', '', `--${tk}`));
      const vals = el('span'); vals.append(el('span', '', hex(rgb(tk, 'light'))), el('span', '', hex(rgb(tk, 'dark')))); meta.append(vals);
      card.append(chips, meta); grid.append(card);
    }
    g.append(grid); sw.append(g);
  }

  // ---- spacing scale ----
  const sp = document.getElementById('space-scale');
  for (let i = 1; i <= 9; i++) { const row = el('div'); const bar = el('i'); bar.style.width = `var(--s${i})`; row.append(bar, el('span', '', `--s${i} · ${getComputedStyle(document.documentElement).getPropertyValue(`--s${i}`).trim()}`)); sp.append(row); }

  // ---- contrast table (measured from the live tokens) ----
  const PAIRS = [
    ['ink', 'bg', 'Body text on page', 4.5], ['ink', 'surface', 'Body text on cards', 4.5], ['ink-2', 'surface', 'Secondary text', 4.5], ['ink-3', 'surface', 'Tertiary text, captions', 4.5],
    ['ink-3', 'surface-2', 'Table headers', 4.5], ['watch', 'surface', 'Links, active nav', 4.5], ['watch', 'watch-soft', 'Selected nav item', 4.5], ['on-watch', 'watch', 'Primary button label', 4.5],
    ['halo', 'surface', 'Gold labels', 4.5], ['halo', 'halo-soft', 'Needs-review chip', 4.5], ['ok', 'ok-soft', 'Verified chip', 4.5],
    ['sev-critical', 'sev-critical-soft', 'Critical chip', 4.5], ['sev-high', 'sev-high-soft', 'High chip', 4.5], ['sev-medium', 'sev-medium-soft', 'Medium chip', 4.5], ['sev-low', 'sev-low-soft', 'Low chip', 4.5],
    ['on-night', 'night', 'Hero and footer text', 4.5], ['on-night-2', 'night', 'Hero secondary text', 4.5], ['line-strong', 'surface', 'Input borders', 3], ['focus-color', 'surface', 'Focus ring', 3], ['chart-1', 'surface', 'Chart bars', 3],
  ];
  const tb = document.querySelector('#contrast tbody');
  for (const [fg, bg, use, need] of PAIRS) {
    const tr = el('tr'); tr.append(el('td', '', `--${fg} / --${bg}`), el('td', '', use));
    for (const t of ['light', 'dark']) { const r = ratio(rgb(fg, t), rgb(bg, t)); const td = el('td', 'num'); const s = el('span', r >= need ? 'pass' : 'fail', `${r.toFixed(2)}:1 ${r >= need ? '✓' : '✗'}`); td.append(s); tr.append(td); }
    tr.append(el('td', 'num', `${need}:1`)); tb.append(tr);
  }

  // ---- small interactive bits ----
  const k = document.getElementById('keydemo');
  if (k) { let s = ''; const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; for (let i = 0; i < 640; i++) s += A[(i * 37 + 11) % 64]; k.textContent = s; }
  for (const b of document.querySelectorAll('[data-demo-switch]')) b.addEventListener('click', () => { const on = b.getAttribute('aria-checked') !== 'true'; b.setAttribute('aria-checked', String(on)); b.closest('.kill')?.classList.toggle('on', on); });
  for (const tl of document.querySelectorAll('.tabs')) tl.addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; for (const x of tl.querySelectorAll('button')) x.setAttribute('aria-selected', String(x === b)); });
})();
