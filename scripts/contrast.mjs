// WCAG 2.2 contrast check for the design tokens: node scripts/contrast.mjs public/tokens.css [md]
// Exits non-zero when any text/background or UI-boundary pair misses its minimum, in either theme.
import fs from 'node:fs';
const css = fs.readFileSync(process.argv[2], 'utf8');
const block = (sel) => { const i = css.indexOf(sel + ' {'); const j = css.indexOf('\n}', i); const o = {}; for (const m of css.slice(i, j).matchAll(/--([\w-]+):\s*(#[0-9A-Fa-f]{6})/g)) o[m[1]] = m[2]; return o; };
const themes = { Day: block(':root, [data-theme="light"]'), Night: block('[data-theme="dark"]') };
const lum = (h) => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
const cr = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const pairs = [
  ['ink', 'bg', 4.5], ['ink', 'surface', 4.5], ['ink-2', 'surface', 4.5], ['ink-2', 'bg', 4.5], ['ink-3', 'surface', 4.5], ['ink-3', 'bg', 4.5], ['ink-3', 'surface-2', 4.5],
  ['watch', 'surface', 4.5], ['watch', 'bg', 4.5], ['watch', 'watch-soft', 4.5], ['on-watch', 'watch', 4.5], ['on-watch', 'watch-hover', 4.5],
  ['halo', 'surface', 4.5], ['halo', 'halo-soft', 4.5], ['ok', 'surface', 4.5], ['ok', 'ok-soft', 4.5],
  ['sev-critical', 'surface', 4.5], ['sev-critical', 'sev-critical-soft', 4.5], ['sev-high', 'sev-high-soft', 4.5], ['sev-medium', 'sev-medium-soft', 4.5], ['sev-low', 'sev-low-soft', 4.5],
  ['line-strong', 'surface', 3], ['focus-color', 'surface', 3], ['focus-color', 'bg', 3], ['chart-1', 'surface', 3],
  ['on-night', 'night', 4.5], ['on-night-2', 'night', 4.5], ['on-night-3', 'night', 4.5], ['halo-bright', 'night', 4.5],
];
let bad = 0; const rows = [];
for (const [t, v] of Object.entries(themes)) for (const [fg, bgk, min] of pairs) {
  if (!v[fg] || !v[bgk]) { console.log('missing', t, fg, bgk); bad++; continue; }
  const r = cr(v[fg], v[bgk]); const ok = r >= min; if (!ok) bad++;
  rows.push(`| ${t} | \`--${fg}\` on \`--${bgk}\` | ${v[fg]} / ${v[bgk]} | ${r.toFixed(2)}:1 | ${min}:1 | ${ok ? 'pass' : '**FAIL**'} |`);
}
if (process.argv[3] === 'md') console.log(rows.join('\n')); else for (const r of rows) if (r.includes('FAIL') || process.argv[3] === 'all') console.log(r);
console.log(`${rows.length} pairs, ${bad} failing`);
process.exitCode = bad ? 1 : 0;
