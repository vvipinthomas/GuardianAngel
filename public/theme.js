// GuardianAngel theme controller — loaded synchronously in <head> on every page so the right theme is applied
// before first paint (no flash). Modes: "auto" (follow the operating system), "light" (Day), "dark" (Night).
// The resolved theme is written to <html data-theme>; the choice is remembered per browser.
// Any element with [data-theme-switch] gets an accessible Auto / Day / Night switch.
(() => {
  const KEY = 'ga-theme';
  const root = document.documentElement;
  const mq = window.matchMedia ? matchMedia('(prefers-color-scheme: dark)') : { matches: false, addEventListener() {} };
  const read = () => { try { const v = localStorage.getItem(KEY); return v === 'light' || v === 'dark' ? v : 'auto'; } catch { return 'auto'; } };
  let mode = read();
  const resolved = () => (mode === 'auto' ? (mq.matches ? 'dark' : 'light') : mode);
  const meta = () => {
    let m = document.querySelector('meta[name="theme-color"]');
    if (!m && document.head) { m = document.createElement('meta'); m.name = 'theme-color'; document.head.append(m); }
    if (m) m.content = resolved() === 'dark' ? '#080B13' : '#F5F6FA';
  };
  const apply = (animate) => {
    if (animate) { root.classList.add('theme-anim'); clearTimeout(apply.t); apply.t = setTimeout(() => root.classList.remove('theme-anim'), 400); }
    root.dataset.theme = resolved();
    root.dataset.themeMode = mode;
    meta();
    for (const sw of document.querySelectorAll('.theme-switch')) for (const b of sw.querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
    window.dispatchEvent(new CustomEvent('ga-theme', { detail: { mode, theme: resolved() } }));
  };
  const set = (m) => { mode = m; try { if (m === 'auto') localStorage.removeItem(KEY); else localStorage.setItem(KEY, m); } catch {} apply(true); };
  apply(false);
  mq.addEventListener?.('change', () => { if (mode === 'auto') apply(true); });
  window.addEventListener('storage', (e) => { if (e.key === KEY) { mode = read(); apply(true); } }); // keep tabs in sync

  const ICONS = {
    auto: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
    light: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    dark: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/></svg>',
  };
  const LABELS = { auto: 'Auto (match system)', light: 'Day theme', dark: 'Night theme' };
  const mount = (host) => {
    if (host.dataset.mounted) return; host.dataset.mounted = '1';
    const g = document.createElement('div');
    g.className = 'theme-switch' + (host.dataset.themeSwitch === 'night' ? ' on-night' : '');
    g.setAttribute('role', 'group'); g.setAttribute('aria-label', 'Colour theme');
    for (const m of ['auto', 'light', 'dark']) {
      const b = document.createElement('button');
      b.type = 'button'; b.dataset.mode = m; b.title = LABELS[m]; b.setAttribute('aria-label', LABELS[m]);
      b.setAttribute('aria-pressed', String(m === mode)); b.innerHTML = ICONS[m];
      b.addEventListener('click', () => set(m));
      g.append(b);
    }
    host.append(g);
  };
  const scan = () => document.querySelectorAll('[data-theme-switch]:not([data-mounted])').forEach(mount);
  window.GATheme = { get mode() { return mode; }, get theme() { return resolved(); }, set, mount: scan };
  const watch = () => { scan(); new MutationObserver((ms) => { if (ms.some((m) => m.addedNodes.length)) scan(); }).observe(document.body, { childList: true, subtree: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => { meta(); watch(); }); else watch();
})();
