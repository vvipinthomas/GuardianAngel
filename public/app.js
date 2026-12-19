// GuardianAngel console — vanilla JS, no dependencies, CSP-strict (no inline script/style).
import { qrSvg } from './qr.js';
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const h = (strings, ...vals) => strings.reduce((a, s, i) => a + s + (i < vals.length ? (vals[i]?.__raw ?? (Array.isArray(vals[i]) ? vals[i].map((x) => x?.__raw ?? esc(x)).join('') : esc(vals[i]))) : ''), '');
const raw = (s) => ({ __raw: s });
const fmt = { money: (n) => '$' + (+n || 0).toFixed((+n || 0) < 1 ? 4 : 2), num: (n) => (+n || 0).toLocaleString(), ago: (t) => { if (!t) return '—'; const s = (Date.now() - t) / 1000; return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86400)}d ago`; }, time: (t) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }) };
let ME = null, CSRF = '';

// Theme (Auto / Day / Night) is applied before first paint by /theme.js; switches mount into [data-theme-switch].
const mountTheme = () => window.GATheme?.mount();

async function api(path, opts = {}) {
  const res = await fetch(path, { method: opts.method || (opts.body ? 'POST' : 'GET'), credentials: 'same-origin', headers: { 'content-type': 'application/json', ...(CSRF ? { 'x-csrf-token': CSRF } : {}) }, body: opts.body ? JSON.stringify(opts.body) : undefined });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('json') ? await res.json() : await res.text();
  if (!res.ok) { const e = new Error(data?.error?.message || data?.error || `HTTP ${res.status}`); e.status = res.status; e.code = data?.code; throw e; }
  return data;
}
function toast(msg, err = false) { const d = document.createElement('div'); d.textContent = msg; if (err) d.className = 'err'; $('#toast').append(d); setTimeout(() => d.remove(), err ? 7000 : 3500); }
const guard = (fn) => async (...a) => { try { return await fn(...a); } catch (e) { toast(e.message, true); } };
function applyDims(root = document) { for (const el of $$('[data-w]', root)) el.style.width = el.dataset.w + '%'; for (const el of $$('[data-hh]', root)) el.style.height = el.dataset.hh + '%'; }

function modal(title, bodyHtml, { submit = 'Save', onSubmit, wide } = {}) {
  const d = $('#dlg');
  d.innerHTML = h`<form method="dialog"><div class="dh"><h2>${title}</h2></div><div class="db form">${raw(bodyHtml)}</div><div class="df"><button class="btn" value="cancel" formnovalidate>Cancel</button>${onSubmit ? raw(h`<button class="btn primary" value="ok">${submit}</button>`) : ''}</div></form>`;
  d.classList.toggle('wide', !!wide);
  d.showModal();
  const form = $('form', d);
  form.onsubmit = async (ev) => {
    if (ev.submitter?.value !== 'ok') return;
    ev.preventDefault();
    const data = Object.fromEntries(new FormData(form)); for (const c of $$('input[type=checkbox][name]', form)) data[c.name] = c.checked;
    try { const keep = await onSubmit(data, d); if (keep !== true) d.close(); } catch (e) { toast(e.message, true); }
  };
  return d;
}

// ---------------- icons ----------------
const I = {
  overview: '<path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-4H4zM14 8h6V4h-6z"/>',
  protect: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  crew: '<circle cx="8" cy="9" r="3"/><circle cx="16" cy="9" r="3"/><path d="M3 19c.8-3 2.8-4.5 5-4.5s4.2 1.5 5 4.5M11 19c.8-3 2.8-4.5 5-4.5s4.2 1.5 5 4.5"/>',
  gateway: '<path d="M4 7h16M4 12h16M4 17h16"/><circle cx="8" cy="7" r="1.5"/><circle cx="16" cy="12" r="1.5"/><circle cx="10" cy="17" r="1.5"/>',
  mcp: '<path d="M7 7h4v4H7zM13 13h4v4h-4zM11 9h4v4"/><path d="M3 12h4M17 12h4M12 3v4M12 17v4"/>',
  trust: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
  usage: '<path d="M4 20V10M10 20V4M16 20v-7M21 20H3"/>',
  access: '<circle cx="9" cy="8" r="3.5"/><path d="M3 20c.7-3.6 3-5.5 6-5.5s5.3 1.9 6 5.5"/><path d="M16 4.5a3.5 3.5 0 010 7M18 14.8c1.6.8 2.6 2.5 3 5.2"/>',
};
const icon = (n) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${I[n]}</svg>`;
const MARK = `<svg class="halo-mark" viewBox="0 0 40 40" aria-hidden="true"><ellipse class="ring" cx="20" cy="7" rx="10" ry="3.4"/><path class="shield" d="M20 12l11 4v8c0 7-5 11.5-11 13.5C14 35.5 9 31 9 24v-8z"/></svg>`;
const sev = (s) => h`<span class="chip sev sev-${s}">${s}</span>`;
const sevBar = (c = {}) => { const t = ['critical', 'high', 'medium', 'low'].reduce((a, k) => a + (c[k] || 0), 0) || 1; return `<div class="sevbar">${['critical', 'high', 'medium', 'low'].map((k) => (c[k] ? `<span class="${k}" data-w="${(100 * c[k] / t).toFixed(1)}" title="${c[k]} ${k}"></span>` : '')).join('')}</div>`; };
// Budgets: spent vs budget with a reset period. Colours shift at 80% and 100%.
const PERIOD_LABEL = { '': 'total', daily: 'per day', weekly: 'per week', monthly: 'per month' };
const meter = (spent, budget, period) => {
  if (!(budget > 0)) return h`<span class="small">${fmt.money(spent)}</span> <span class="xs muted">no budget</span>`;
  const pct = Math.min(100, (100 * (spent || 0)) / budget);
  return h`<div class="meter" role="meter" aria-valuemin="0" aria-valuemax="${budget}" aria-valuenow="${spent || 0}" aria-label="Budget used"><span class="${pct >= 100 ? 'over' : pct >= 80 ? 'warn' : ''}" data-w="${pct.toFixed(1)}"></span></div><div class="xs muted">${fmt.money(spent)} of ${fmt.money(budget)} ${PERIOD_LABEL[period || '']}</div>`;
};
const periodSelect = (cur = '') => h`<select name="budget_period">${raw([['', 'Total — never resets'], ['daily', 'Resets daily (UTC)'], ['weekly', 'Resets weekly (Monday, UTC)'], ['monthly', 'Resets monthly (UTC)']].map(([v, l]) => h`<option value="${v}" ${v === (cur || '') ? 'selected' : ''}>${l}</option>`).join(''))}</select>`;
const teamSelect = (teams, cur = '') => h`<select name="team_id"><option value="">No team</option>${raw(teams.map((t) => h`<option value="${t.id}" ${t.id === cur ? 'selected' : ''}>${t.name}</option>`).join(''))}</select>`;
// Opt-in guardrail checkboxes (named "gr:<rule>") and the reader that turns them back into a list.
const ruleChecks = (rules, chosen = []) => { const opt = rules.filter((r) => !r.default_on && r.enabled); return opt.length ? h`<fieldset class="checks"><legend class="small">Extra guardrails (opt-in rules)</legend>${raw(opt.map((r) => h`<label class="check"><input type="checkbox" name="gr:${r.name}" ${chosen.includes(r.name) ? 'checked' : ''}> ${r.name} <span class="xs muted">${r.action} · ${r.stage}</span></label>`).join(''))}</fieldset>` : ''; };
const chosenRules = (d) => Object.keys(d).filter((k) => k.startsWith('gr:') && d[k]).map((k) => k.slice(3));
const list = (v) => (Array.isArray(v) ? v : (() => { try { return JSON.parse(v || '[]'); } catch { return []; } })());
const statusChip = (s) => { const m = { 'awaiting-review': 'halo', clean: 'ok', 'patch-ready': 'halo', running: 'watch', queued: 'watch', failed: 'sev sev-critical', scanned: '', advisories: '' }; return h`<span class="chip ${m[s] || ''}">${String(s || '').replace('-', ' ')}</span>`; };

// ---------------- auth screens ----------------
const MS_LOGO = '<svg viewBox="0 0 21 21" width="18" height="18" aria-hidden="true"><rect x="1" y="1" width="9" height="9" fill="#f25022"/><rect x="11" y="1" width="9" height="9" fill="#7fba00"/><rect x="1" y="11" width="9" height="9" fill="#00a4ef"/><rect x="11" y="11" width="9" height="9" fill="#ffb900"/></svg>';
async function authFlow(opts = {}) {
  const app = $('#app');
  const setup = await api('/api/setup');
  const shell = (inner) => { app.innerHTML = `<div class="auth-wrap"><div class="auth-theme" data-theme-switch></div><div class="card auth-card"><div class="brand">${MARK}<div><div class="brand-name">GuardianAngel</div><div class="brand-sub">AI gateway · agent harness · self-healing security</div></div></div>${inner}</div></div>`; };
  if (setup.needsSetup) {
    shell(h`<h2>First-run setup</h2><p class="muted small">Paste the one-time bootstrap token printed in the server log. There are no default credentials.</p>
      <form class="form" id="f"><label class="f">Bootstrap token<input name="token" required autocomplete="off"></label><label class="f">Admin email<input name="email" type="email" required></label><label class="f">Password (12+ characters)<input name="password" type="password" minlength="12" required autocomplete="new-password"></label><button class="btn primary">Create admin</button></form>`);
    $('#f').onsubmit = guard(async (e) => { e.preventDefault(); await api('/api/setup', { body: Object.fromEntries(new FormData(e.target)) }); toast('Admin created — sign in'); authFlow(); });
    return;
  }
  // One-shot messages and links that arrive in the URL (SSO errors, email links), then cleaned away.
  const qs = new URLSearchParams(location.search);
  const NOTICES = { verified: ['', 'Email confirmed — you can sign in now.'], pending: ['', 'Email confirmed. An admin must approve your account before you can sign in; you will get an email.'], 'link-invalid': ['danger', 'That link is invalid or has expired. Ask for a new one.'] };
  let banner = '';
  if (qs.get('sso_error')) banner = h`<div class="banner danger">${qs.get('sso_error')}</div>`;
  else if (NOTICES[qs.get('notice')]) { const [cls, msg] = NOTICES[qs.get('notice')]; banner = h`<div class="banner ${cls}">${msg}</div>`; }
  const resetToken = qs.get('reset');
  if (location.search) history.replaceState(null, '', location.pathname + location.hash);
  if (opts.mfa) return mfaScreen();
  if (resetToken) return resetScreen(resetToken);
  const o = await api('/api/auth/options').catch(() => ({ sso: [] }));
  const ssoBtns = o.sso.map((p) => h`<a class="btn sso-btn" href="/api/sso/${encodeURIComponent(p.id)}/start">${raw(p.kind === 'entra' ? MS_LOGO : '')}<span>Sign in with ${p.name}</span></a>`).join('');
  shell(h`${raw(banner)}<h2>Sign in</h2><p class="muted small">Every action you take here is recorded in a signed, tamper-evident audit log.</p>
    ${raw(ssoBtns ? `<div class="form">${ssoBtns}</div><div class="or" role="separator"><span>or with email</span></div>` : '')}
    <form class="form" id="f"><label class="f">Email<input name="email" type="email" required autocomplete="username"></label><label class="f">Password<input name="password" type="password" required autocomplete="current-password"></label><button class="btn primary">Sign in</button></form>
    <div class="row spread small mt">${raw(o.forgotPassword ? '<a href="#" id="forgot">Forgot password?</a>' : '<span></span>')}${raw(o.register ? '<a href="#" id="reg">Create an account</a>' : '')}</div>`);
  $('#f').onsubmit = guard(async (e) => { e.preventDefault(); const r = await api('/api/login', { body: Object.fromEntries(new FormData(e.target)) }); CSRF = r.csrf; if (r.mfaRequired) return mfaScreen(); if (r.mustEnrollMfa) return enrollScreen(); start(); });
  const back = () => { const a = $('#back'); if (a) a.onclick = (e) => { e.preventDefault(); authFlow(); }; };
  if ($('#forgot')) $('#forgot').onclick = (e) => { e.preventDefault();
    shell(h`<h2>Reset your password</h2><p class="muted small">We'll email you a link that works once and expires in an hour.</p><form class="form" id="f"><label class="f">Email<input name="email" type="email" required autocomplete="username"></label><button class="btn primary">Email me a link</button></form><p class="small mt"><a href="#" id="back">Back to sign in</a></p>`); back();
    $('#f').onsubmit = guard(async (ev) => { ev.preventDefault(); await api('/api/password/forgot', { body: Object.fromEntries(new FormData(ev.target)) }); $('#f').outerHTML = '<div class="banner" role="status">If that address has an account with a password, a reset link is on its way. Check your inbox and spam folder.</div>'; }); };
  if ($('#reg')) $('#reg').onclick = (e) => { e.preventDefault();
    const r = o.register;
    shell(h`<h2>Create an account</h2><p class="muted small">${r.domains.length ? `Open to ${r.domains.map((d) => '@' + d).join(', ')} addresses. ` : ''}${r.verifyEmail ? 'We will email you a link to confirm your address.' : ''}${r.adminApproval ? ' An admin approves new accounts.' : ''}</p>
      <form class="form" id="f"><label class="f">Name<input name="name" autocomplete="name" maxlength="80"></label><label class="f">Work email<input name="email" type="email" required autocomplete="email"></label><label class="f">Password (12+ characters)<input name="password" type="password" minlength="12" required autocomplete="new-password"></label><button class="btn primary">Create account</button></form><p class="small mt"><a href="#" id="back">Back to sign in</a></p>`); back();
    $('#f').onsubmit = guard(async (ev) => { ev.preventDefault(); const res = await api('/api/register', { body: Object.fromEntries(new FormData(ev.target)) });
      $('#f').outerHTML = res.next === 'check-email' ? '<div class="banner" role="status">Check your inbox for a link to confirm your email address. It expires in 24 hours.</div>' : '<div class="banner" role="status">Thanks — an admin will review your account. You will get an email when it is approved.</div>'; }); };
  function resetScreen(token) {
    shell(h`<h2>Choose a new password</h2><form class="form" id="f"><label class="f">New password (12+ characters)<input name="password" type="password" minlength="12" required autocomplete="new-password"></label><button class="btn primary">Set password</button></form><p class="small mt"><a href="#" id="back">Back to sign in</a></p>`); back();
    $('#f').onsubmit = guard(async (ev) => { ev.preventDefault(); await api('/api/password/reset', { body: { token, password: new FormData(ev.target).get('password') } }); toast('Password changed — sign in'); authFlow(); });
  }
  function mfaScreen() {
    shell(h`<h2>Two-step check</h2><p class="muted small">Enter the 6-digit code from your authenticator app.</p><form class="form" id="f"><label class="f">Code<input name="code" inputmode="numeric" pattern="\\d{6}" maxlength="6" required autocomplete="one-time-code"></label><button class="btn primary">Verify</button></form>`);
    $('#f').onsubmit = guard(async (e) => { e.preventDefault(); await api('/api/mfa/verify', { body: Object.fromEntries(new FormData(e.target)) }); start(); });
  }
}
async function enrollScreen() {
  const r = await api('/api/mfa/enroll', { body: {} });
  $('#app').innerHTML = h`<div class="auth-wrap"><div class="auth-theme" data-theme-switch></div><div class="card auth-card"><div class="brand">${raw(MARK)}<div class="brand-name">Protect your account</div></div>
    <p class="small">Multi-factor sign-in is required for your account. Scan this QR code with Google Authenticator, 1Password, Authy or Microsoft Authenticator:</p>
    <div class="qr">${raw(qrSvg(r.otpauth, { label: 'QR code to add GuardianAngel to your authenticator app' }))}</div>
    <details class="small"><summary>Can't scan? Enter the key manually</summary><pre class="code">${r.secret.replace(/(.{4})/g, '$1 ').trim()}</pre><p class="xs muted">Or import: <span class="mono">${r.otpauth}</span></p></details>
    <form class="form" id="f"><label class="f">6-digit code<input name="code" inputmode="numeric" maxlength="6" required autocomplete="one-time-code"></label><button class="btn primary">Turn on MFA</button></form></div></div>`;
  $('#f').onsubmit = guard(async (e) => { e.preventDefault(); await api('/api/mfa/confirm', { body: Object.fromEntries(new FormData(e.target)) }); toast('MFA on'); start(); });
}

// ---------------- shell ----------------
const PAGES = [['overview', 'Overview'], ['usage', 'My usage'], ['protect', 'Protect'], ['crew', 'Crew'], ['gateway', 'Gateway'], ['access', 'Access'], ['mcp', 'MCP'], ['trust', 'Trust']];
const canManage = () => ['admin', 'security'].includes(ME.role); // matches the server's 'gateway' permission
function renderShell() {
  const pages = PAGES.filter(([k]) => k !== 'access' || canManage());
  $('#app').innerHTML = h`<div class="shell"><aside class="side"><div class="brand">${raw(MARK)}<div><div class="brand-name">GuardianAngel</div><div class="brand-sub">Vigil for your software</div></div></div>
    <nav class="nav" aria-label="Main">${raw(pages.map(([k, l]) => { const n = k === 'access' ? (ME.pending?.budgetRequests || 0) + (ME.pending?.registrations || 0) : 0; return `<a href="#/${k}" data-page="${k}">${icon(k)}<span>${l}</span>${n ? `<span class="badge" aria-label="${n} waiting for approval">${n}</span>` : ''}</a>`; }).join(''))}</nav>
    <div class="side-foot"><div class="links"><a href="/">Home</a><a href="/guide/" target="_blank" rel="noopener">Guide</a><a href="/design/" target="_blank" rel="noopener">Design</a>${raw(ME.hasPassword ? '<button class="linkish" id="pw" type="button" title="Change your password">Password</button>' : '')}</div><div class="kill" id="kill"><span>Agent kill switch</span><button class="switch" role="switch" aria-checked="false" aria-label="Kill switch"></button></div>
    ${raw(ME.budget?.budget > 0 ? h`<div class="small"><div class="xs muted">Your budget</div>${raw(meter(ME.budget.spent, ME.budget.budget, ME.budget.period))}</div>` : '')}
    <div class="who"><span class="av" aria-hidden="true">${(ME.email || '?').slice(0, 1)}</span><span class="em" title="${ME.email}">${ME.email}</span><span class="chip">${ME.role}</span></div>
    <div class="row spread"><span data-theme-switch></span><button class="btn ghost sm" id="out">Sign out</button></div></div></aside>
    <main><div class="mobile-top"><div class="brand-name row">${raw(MARK)}GuardianAngel</div><div class="row"><span data-theme-switch></span><button class="btn ghost sm" id="out-m">Sign out</button></div></div><div id="main"></div></main></div>`;
  mountTheme();
  applyDims($('.side'));
  if ($('#pw')) $('#pw').onclick = () => modal('Change your password', h`<label class="f">Current password<input name="current" type="password" required autocomplete="current-password"></label><label class="f">New password<input name="password" type="password" minlength="12" required autocomplete="new-password"></label><p class="xs muted">Your other signed-in sessions are signed out.</p>`, { submit: 'Change password', onSubmit: async (d) => { await api('/api/me/password', { body: d }); toast('Password changed'); } });
  $('#out').onclick = $('#out-m').onclick = guard(async () => { await api('/api/logout', { body: {} }); location.hash = ''; location.reload(); });
  $('#kill button').onclick = guard(async () => { const on = $('#kill button').getAttribute('aria-checked') !== 'true'; if (on && !confirm('Stop ALL agents and block new jobs?')) return; const r = await api('/api/killswitch', { body: { on } }); setKill(r.on); toast(r.on ? 'Kill switch ON — all agents stopped' : 'Agents resumed'); });
}
function setKill(on) { const k = $('#kill'); if (!k) return; k.classList.toggle('on', on); $('button', k).setAttribute('aria-checked', String(on)); }

let current = null;
async function route() {
  const [page = 'overview', arg] = location.hash.replace(/^#\/?/, '').split('/');
  const active = page === 'job' ? 'protect' : page;
  for (const a of $$('.nav a')) { if (a.dataset.page === active) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
  current = { page, arg };
  const m = $('#main'); m.innerHTML = '<p class="muted">Loading…</p>';
  try { await (VIEWS[page === 'job' ? 'job' : page] || VIEWS.overview)(m, arg); applyDims(m); }
  catch (e) { if (e.code === 'mfa_enroll') return enrollScreen(); m.innerHTML = h`<div class="banner danger">${e.message}</div>`; }
}

// ---------------- views ----------------
const VIEWS = {};
VIEWS.overview = async (m) => {
  const o = await api('/api/overview'); setKill(o.killswitch);
  const sev = Object.fromEntries(o.severity.map((x) => [x.severity, x.n]));
  const max = Math.max(1, ...o.daily.map((d) => d.n));
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">Overview</div><h1>Everything watched. Nothing shipped without proof.</h1><p>One place for your AI traffic, agents and MCP tools — and a crew that finds, fixes and verifies vulnerabilities across your repositories.</p></div>
    <div class="row"><a class="btn" href="#/gateway">Connect a model</a><a class="btn primary" href="#/protect">Protect a repository</a></div></div>
    ${raw(o.killswitch ? '<div class="banner danger"><b>Kill switch is ON.</b> Agents and new remediation jobs are stopped.</div>' : '')}
    <div class="grid g4">
      <div class="card stat halo"><div class="v">${o.openFindings}</div><div class="l">open findings on latest scans</div>${raw(sevBar(sev))}</div>
      <div class="card stat"><div class="v">${o.fixedFindings}</div><div class="l">vulnerabilities fixed & verified</div></div>
      <div class="card stat"><div class="v">${o.prs}</div><div class="l">PRs / MRs waiting for review</div></div>
      <div class="card stat"><div class="v">${o.mttrSec != null ? Math.max(1, Math.round(o.mttrSec / 60)) + 'm' : '—'}</div><div class="l">median time scan → verified fix</div></div>
    </div>
    <div class="grid g2 mt"></div>`;
  const g = $$('.grid', m)[1];
  g.innerHTML = h`<div class="card"><div class="card-head"><h3>AI gateway · 30 days</h3><a class="small" href="#/gateway">Details</a></div>
      <div class="grid g4 small"><div><div class="stat sm"><div class="v">${fmt.num(o.gateway.req)}</div><div class="l">requests</div></div></div><div><div class="stat sm"><div class="v">${fmt.money(o.gateway.cost)}</div><div class="l">spend</div></div></div><div><div class="stat sm"><div class="v">${fmt.num(o.gateway.red)}</div><div class="l">PII items kept private</div></div></div><div><div class="stat sm"><div class="v">${fmt.num(o.gateway.blocked || 0)}</div><div class="l">requests blocked</div></div></div></div>
      <div class="spark" aria-label="Requests per day">${raw(o.daily.map((d) => `<span data-hh="${(100 * d.n / max).toFixed(0)}" title="${esc(d.d)}: ${d.n}"></span>`).join('') || '<span class="muted xs">No traffic yet</span>')}</div></div>
    <div class="card"><div class="card-head"><h3>Latest crew work</h3><a class="small" href="#/protect">All</a></div>
      ${raw(o.jobs.length ? `<div class="table-wrap"><table><tbody>${o.jobs.map((j) => h`<tr><td><a href="#/job/${j.id}">${j.repo}</a><div class="xs muted">${fmt.ago(j.updated)} · ${j.stage}</div></td><td>${raw(sevBar(j.summary.counts))}</td><td>${raw(statusChip(j.status))}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty"><h3>No repositories yet</h3><p>Connect GitHub or GitLab and the crew starts in under a minute.</p><a class="btn primary" href="#/protect">Protect a repository</a></div>')}</div>
    <div class="card"><div class="card-head"><h3>Trust posture</h3></div><dl class="kv"><dt>Encryption at rest</dt><dd>${o.pqc.algorithms[0]} · AES-256-GCM</dd><dt>Audit integrity</dt><dd>${o.pqc.algorithms[1]} signed hash chain</dd><dt>Key ID</dt><dd class="mono">${o.pqc.kid}</dd>
      <dt>Scanners</dt><dd>${raw(Object.entries(o.scanners).map(([k, v]) => `<span class="chip ${v ? 'ok' : ''}">${esc(k)}${v ? '' : ' · off'}</span>`).join(' '))} <span class="chip ok">built-in</span></dd></dl></div>
    <div class="card"><div class="card-head"><h3>MCP tools</h3><a class="small" href="#/mcp">Manage</a></div><div class="grid g3"><div class="stat"><div class="v">${o.mcp.servers}</div><div class="l">servers</div></div><div class="stat"><div class="v">${o.mcp.approved}</div><div class="l">approved tools</div></div><div class="stat"><div class="v">${o.mcp.quarantined}</div><div class="l">quarantined</div></div></div></div>`;
};

// ---- My usage (every user) ----
const DAY_MS = 86400000;
const fmtDay = (d) => new Date(d + 'T00:00:00Z').toLocaleDateString([], { month: 'short', day: 'numeric', timeZone: 'UTC' });
const fmtDate = (t) => new Date(t).toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
const niceStep = (raw) => { const p = 10 ** Math.floor(Math.log10(raw || 1)); return [1, 2, 2.5, 5, 10].map((f) => f * p).find((s) => s >= raw) || 10 * p; };
const PERIOD_DAYS = { daily: 1, weekly: 7 }; // monthly → days in the current month

/** Single-series daily spend columns with an optional "daily budget pace" reference line. */
function spendChart(host, daily, { pace = 0, paceLabel = '' } = {}) {
  host.classList.add('chart');
  let active = -1;
  const draw = () => {
    const W = Math.max(320, Math.floor(host.clientWidth)), H = 230, m = { t: 22, r: 12, b: 28, l: 56 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const max = Math.max(pace, ...daily.map((d) => d.cost)) || 0.01;
    const step = niceStep(max / 4), top = Math.ceil(max / step) * step;
    const dec = Math.min(4, Math.max(0, -Math.floor(Math.log10(step))));
    const y = (v) => m.t + ih - (v / top) * ih;
    const slot = iw / daily.length, bw = Math.max(2, Math.min(24, slot - 2));
    const ticks = []; for (let v = 0; v <= top + step / 2; v += step) ticks.push(v);
    const every = Math.ceil(daily.length / 6);
    const bars = daily.map((d, i) => {
      if (!d.cost) return '';
      const x = m.l + i * slot + (slot - bw) / 2, yb = y(0), yt = Math.min(yb - 1, y(d.cost)), r = Math.min(4, bw / 2, yb - yt);
      return `<path class="bar${i === active ? ' on' : ''}" d="M${x},${yb}V${yt + r}Q${x},${yt} ${x + r},${yt}H${x + bw - r}Q${x + bw},${yt} ${x + bw},${yt + r}V${yb}Z"/>`;
    }).join('');
    const paceY = pace ? y(pace) : null;
    host.innerHTML = `<svg width="${W}" height="${H}" tabindex="0" role="img" aria-label="Daily spend for the last ${daily.length} days. Use the left and right arrow keys to read each day.">
      ${ticks.map((v) => `<line class="grid" x1="${m.l}" x2="${W - m.r}" y1="${y(v)}" y2="${y(v)}"/><text class="axis" x="${m.l - 8}" y="${y(v) + 4}" text-anchor="end">$${v.toFixed(dec)}</text>`).join('')}
      ${daily.map((d, i) => (i % every === 0 || i === daily.length - 1) && (i === daily.length - 1 || daily.length - 1 - i >= every / 2) ? `<text class="axis" x="${m.l + i * slot + slot / 2}" y="${H - 8}" text-anchor="middle">${esc(fmtDay(d.d))}</text>` : '').join('')}
      ${bars}
      ${paceY != null ? `<line class="ref" x1="${m.l}" x2="${W - m.r}" y1="${paceY}" y2="${paceY}"/><text class="ref-label" x="${W - m.r}" y="${paceY - 6}" text-anchor="end">${esc(paceLabel)}</text>` : ''}
    </svg><div class="tip" role="status" aria-live="polite" hidden></div>`;
    const svg = $('svg', host), tip = $('.tip', host);
    const show = (i) => {
      active = Math.max(0, Math.min(daily.length - 1, i));
      for (const b of $$('.bar', host)) b.classList.remove('on');
      const d = daily[active];
      const barEl = $$('.bar', host)[daily.slice(0, active + 1).filter((x) => x.cost).length - 1];
      if (d.cost && barEl) barEl.classList.add('on');
      tip.hidden = false;
      tip.innerHTML = h`<b>${fmtDay(d.d)}</b><div>${fmt.money(d.cost)} spent</div><div class="muted">${fmt.num(d.n)} requests · ${fmt.num(d.tokens)} tokens${d.blocked ? ` · ${d.blocked} blocked` : ''}</div>`;
      const cx = m.l + active * slot + slot / 2;
      tip.style.left = Math.min(W - tip.offsetWidth - 4, Math.max(4, cx - tip.offsetWidth / 2)) + 'px';
      tip.style.top = Math.max(0, (d.cost ? y(d.cost) : y(0)) - tip.offsetHeight - 10) + 'px';
    };
    const hide = () => { active = -1; tip.hidden = true; for (const b of $$('.bar', host)) b.classList.remove('on'); };
    svg.addEventListener('pointermove', (e) => { const r = svg.getBoundingClientRect(); const i = Math.floor((e.clientX - r.left - m.l) / slot); if (i >= 0 && i < daily.length) show(i); else hide(); });
    svg.addEventListener('pointerleave', hide);
    svg.addEventListener('focus', () => show(active >= 0 ? active : daily.length - 1));
    svg.addEventListener('blur', hide);
    svg.addEventListener('keydown', (e) => { if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); show((active < 0 ? daily.length - 1 : active) + (e.key === 'ArrowLeft' ? -1 : 1)); } if (e.key === 'Escape') hide(); });
  };
  draw();
  let w = host.clientWidth;
  const ro = new ResizeObserver(() => { if (Math.abs(host.clientWidth - w) > 4) { w = host.clientWidth; draw(); } });
  ro.observe(host);
}

function requestBudgetModal(p, preset) {
  const opts = [
    ...(p.user.budget > 0 ? [{ scope: 'user', id: '', label: `My budget — ${fmt.money(p.user.budget)} ${PERIOD_LABEL[p.user.period || '']}`, cur: p.user.budget }] : []),
    ...(p.team?.budget > 0 ? [{ scope: 'team', id: p.team.id, label: `Team ${p.team.name} — ${fmt.money(p.team.budget)} ${PERIOD_LABEL[p.team.period || '']}`, cur: p.team.budget }] : []),
    ...p.keys.filter((k) => k.budget > 0).map((k) => ({ scope: 'key', id: k.id, label: `Key ${k.name} — ${fmt.money(k.budget)} ${PERIOD_LABEL[k.period || '']}`, cur: k.budget })),
  ];
  if (!opts.length) return toast('None of your budgets has a limit, so there is nothing to request.');
  const sel = preset ? opts.findIndex((o) => o.scope === preset.scope && (o.id || '') === (preset.id || '')) : 0;
  const d = modal('Request more budget', h`<label class="f">Which budget<select name="which">${raw(opts.map((o, i) => h`<option value="${i}" ${i === Math.max(0, sel) ? 'selected' : ''}>${o.label}</option>`).join(''))}</select></label>
    <label class="f">New budget, USD<input name="requested" type="number" min="0.01" step="0.01" required></label>
    <label class="f">Why do you need it?<textarea name="reason" required minlength="10" maxlength="1000" placeholder="e.g. Load-testing the support bot this week before launch"></textarea></label>
    <p class="xs muted">Admins and security approvers are notified. Nobody can approve their own request.</p>`,
  { submit: 'Send request', onSubmit: async (v) => { const o = opts[+v.which]; await api('/api/budget-requests', { body: { scope: o.scope, target_id: o.id, requested: +v.requested, reason: v.reason } }); toast('Request sent'); route(); } });
  const amount = $('[name=requested]', d), which = $('[name=which]', d);
  const preset2 = () => { const o = opts[+which.value]; amount.min = (o.cur + 0.01).toFixed(2); amount.value = (Math.ceil(o.cur * 2 * 100) / 100).toFixed(2); };
  which.onchange = preset2; preset2();
}

const REQ_CHIP = { pending: 'watch', approved: 'ok', denied: 'sev sev-high flag', cancelled: '' };
VIEWS.usage = async (m) => {
  const p = await api('/api/portal?days=30');
  const u = p.user, o = u.outlook;
  const periodDays = u.period === 'monthly' || !u.period ? new Date(Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth() + 1, 0)).getUTCDate() : PERIOD_DAYS[u.period];
  const pace = u.budget > 0 ? u.budget / (u.period ? periodDays : periodDays) : 0;
  const change = p.previousCost > 0 ? ((p.totals.cost - p.previousCost) / p.previousCost) * 100 : null;
  const periodName = u.period ? { daily: 'today', weekly: 'this week', monthly: 'this month' }[u.period] : 'this month';
  const pending = p.requests.filter((r) => r.status === 'pending').length;
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">My usage</div><h1>${u.name || u.email}</h1><p>Your AI budget, what you have used, and how fast. Spend counts every key you own plus your requests from the console.</p></div>
    <div class="row"><a class="btn" href="/api/me/export" title="Everything GuardianAngel holds about you (PIPEDA / Quebec Law 25 access request)">Download my data</a><button class="btn primary" id="ask">Request more budget</button></div></div>
    ${raw(o.runsOutAt ? h`<div class="banner danger" role="status"><b>Heads-up:</b>&nbsp;at your last-7-day pace (${fmt.money(o.perDay)}/day) your budget runs out around <b>&nbsp;${fmtDate(o.runsOutAt)}</b>${o.periodEnd ? `, before it resets on ${fmtDate(o.periodEnd)}` : ''}.</div>` : '')}
    ${raw(u.budget > 0 && u.spent >= u.budget ? '<div class="banner danger" role="status"><b>Your budget is used up.</b>&nbsp;Requests through your keys are refused until it resets or an approver raises it.</div>' : '')}
    <div class="grid g4">
      <div class="card stat halo"><div class="l">My budget</div>${raw(u.budget > 0 ? h`<div class="v">${fmt.money(Math.max(0, u.budget - u.spent))}</div><div class="l">left ${u.period ? PERIOD_LABEL[u.period].replace('per ', 'this ') : 'in total'}</div>${raw(meter(u.spent, u.budget, u.period))}` : h`<div class="v">${fmt.money(u.spent)}</div><div class="l">spent · no personal limit</div>`)}</div>
      <div class="card stat"><div class="l">Team</div>${raw(p.team ? (p.team.budget > 0 ? h`<div class="v">${fmt.money(Math.max(0, p.team.budget - p.team.spent))}</div><div class="l">left for ${p.team.name}</div>${raw(meter(p.team.spent, p.team.budget, p.team.period))}` : h`<div class="v">${p.team.name}</div><div class="l">no team limit</div>`) : '<div class="v">—</div><div class="l">not in a team</div>')}</div>
      <div class="card stat"><div class="l">Spent ${periodName}</div><div class="v">${fmt.money(o.spent)}</div><div class="l">${o.projected != null ? `≈ ${fmt.money(o.projected)} by ${fmtDate(o.periodEnd - DAY_MS)} at your 7-day pace` : `≈ ${fmt.money(o.perMonth)} a month at your 7-day pace`}</div></div>
      <div class="card stat"><div class="l">Last 30 days</div><div class="v">${fmt.num(p.totals.requests)}</div><div class="l">requests · ${fmt.num(p.totals.tokens)} tokens · ${fmt.money(p.totals.cost)}${change != null ? ` (${change >= 0 ? '+' : ''}${change.toFixed(0)}% vs previous 30 days)` : ''}</div></div>
    </div>
    <div class="card mt"><div class="card-head"><h3>Daily spend · last 30 days</h3><span class="xs muted">UTC days${pace ? ' · line = daily pace that keeps you inside your budget' : ''}</span></div>
      ${raw(p.totals.requests ? '<div id="chart" class="chart-host"></div>' : '<div class="empty"><h3>No usage yet</h3><p>Create a key under Gateway → Keys and point any OpenAI SDK at this gateway.</p></div>')}
      <details class="mt"><summary class="small">Show as table</summary><div class="table-wrap"><table><thead><tr><th>Day (UTC)</th><th class="num">Requests</th><th class="num">Tokens</th><th class="num">Spend</th><th class="num">Blocked</th></tr></thead><tbody>${raw(p.daily.slice().reverse().map((d) => h`<tr><td>${fmtDay(d.d)}</td><td class="num">${fmt.num(d.n)}</td><td class="num">${fmt.num(d.tokens)}</td><td class="num">${fmt.money(d.cost)}</td><td class="num">${d.blocked || ''}</td></tr>`).join(''))}</tbody></table></div></details></div>
    <div class="grid g2 mt">
      <div class="card"><div class="card-head"><h3>My keys</h3><a class="small" href="#/gateway/keys">Manage</a></div>${raw(p.keys.length ? `<div class="table-wrap"><table><thead><tr><th>Key</th><th>Budget</th><th></th></tr></thead><tbody>${p.keys.map((k) => h`<tr><td><b>${k.name}</b><div class="xs muted mono">${k.prefix}…${k.expires ? ' · expires ' + fmtDate(k.expires) : ''}</div></td><td class="budget-cell">${raw(meter(k.spent, k.budget, k.period))}</td><td class="num">${raw(k.budget > 0 ? h`<button class="btn sm" data-ask="key|${k.id}">Request more</button>` : '')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">You have no keys yet.</p>')}</div>
      <div class="card"><div class="card-head"><h3>By model · 30 days</h3></div>${raw(p.byModel.length ? `<div class="table-wrap"><table><thead><tr><th>Model</th><th class="num">Requests</th><th class="num">Tokens</th><th class="num">Spend</th></tr></thead><tbody>${p.byModel.map((r) => h`<tr><td class="mono small">${r.alias}</td><td class="num">${fmt.num(r.n)}</td><td class="num">${fmt.num(r.tokens)}</td><td class="num">${fmt.money(r.cost)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">No completed requests yet.</p>')}</div>
    </div>
    <div class="card mt"><div class="card-head"><h3>My budget requests${pending ? ` · ${pending} pending` : ''}</h3></div>${raw(p.requests.length ? `<div class="table-wrap"><table><thead><tr><th>When</th><th>Budget</th><th class="num">From → to</th><th>Reason</th><th>Status</th><th></th></tr></thead><tbody>${p.requests.map((r) => h`<tr><td class="small">${fmt.ago(r.created)}</td><td class="small">${r.scope} · ${r.target_name}</td><td class="num small">${fmt.money(r.current)} → ${fmt.money(r.status === 'approved' ? r.approved_amount : r.requested)}</td><td class="small">${r.reason}</td><td><span class="chip ${REQ_CHIP[r.status]}">${r.status}</span>${raw(r.decided_by ? h`<div class="xs muted">${r.decided_by}${r.note ? ': ' + r.note : ''}</div>` : '')}</td><td class="num">${raw(r.status === 'pending' ? h`<button class="btn sm" data-cancel="${r.id}">Withdraw</button>` : '')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">No requests yet. If you need more budget, use “Request more budget”.</p>')}</div>
    <div class="card mt"><div class="card-head"><h3>Latest activity</h3></div>${raw(p.recent.length ? `<div class="table-wrap"><table><thead><tr><th>When</th><th>Key</th><th>Model</th><th class="num">In/Out</th><th class="num">Cost</th><th>Result</th></tr></thead><tbody>${p.recent.map((r) => h`<tr><td class="small">${fmt.ago(r.ts)}</td><td class="small">${r.key_name || 'console'}</td><td class="mono small">${r.alias}</td><td class="num small">${r.in_tok}/${r.out_tok}</td><td class="num small">${fmt.money(r.cost)}</td><td>${raw(r.status === 200 ? '<span class="chip ok">ok</span>' : h`<span class="chip sev sev-high flag">${r.status} ${r.blocked || ''}</span>`)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">Nothing yet.</p>')}</div>`;
  applyDims(m);
  if ($('#chart')) spendChart($('#chart'), p.daily, pace ? { pace, paceLabel: `Daily budget pace ${fmt.money(pace)}` } : {});
  $('#ask').onclick = () => requestBudgetModal(p);
  for (const b of $$('[data-ask]', m)) b.onclick = () => { const [scope, id] = b.dataset.ask.split('|'); requestBudgetModal(p, { scope, id }); };
  for (const b of $$('[data-cancel]', m)) b.onclick = guard(async () => { await api(`/api/budget-requests/${b.dataset.cancel}/cancel`, { body: {} }); toast('Request withdrawn'); route(); });
};

// ---- Protect ----
VIEWS.protect = async (m) => {
  const repos = await api('/api/repos');
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">Protect</div><h1>Your repositories</h1><p>Connect once, import in bulk. On every run the crew maps the app, records how it behaves, scans, fixes the smallest safe way, proves nothing broke, and opens a PR/MR for a human to merge.</p></div>
    <div class="row"><button class="btn" id="local">Add local folder</button><button class="btn" id="all" ${repos.length ? '' : 'disabled'}>Protect all</button><button class="btn primary" id="connect">Connect GitHub / GitLab</button></div></div>
    <div id="list"></div>`;
  $('#connect').onclick = connectWizard; $('#local').onclick = addLocal;
  $('#all').onclick = guard(async () => { const r = await api('/api/repos/protect-all', { body: { mode: 'fix' } }); toast(`${r.jobs.length} jobs queued`); route(); });
  const list = $('#list');
  if (!repos.length) { list.innerHTML = `<div class="card empty"><h3>Nothing connected yet</h3><p>Paste a GitHub or GitLab token (read + PR/MR scope). GuardianAngel lists every repo you can access; tick the ones to protect.</p><button class="btn primary" id="c2">Connect GitHub / GitLab</button></div>`; $('#c2').onclick = connectWizard; return; }
  list.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Repository</th><th>Last run</th><th>Risk</th><th>Status</th><th></th></tr></thead><tbody>${repos.map((r) => h`<tr><td><b>${r.name}</b><div class="xs muted">${r.forge} · ${r.default_branch}${r.has_token ? '' : ' · no token'}</div></td>
    <td class="small">${r.last ? raw(h`<a href="#/job/${r.last.id}">${fmt.ago(r.last.updated)}</a><div class="xs muted">${r.last.summary.recon?.strategy === 'legacy-safe' ? 'legacy-safe mode' : r.last.stage}</div>`) : '—'}</td>
    <td>${raw(r.last ? sevBar(r.last.summary.counts) : '')}<div class="xs muted">${r.last?.summary?.total ?? ''}${r.last ? ' findings' : ''}</div></td><td>${raw(r.last ? statusChip(r.last.status) : '<span class="chip">not run</span>')}</td>
    <td class="num"><div class="row end"><button class="btn sm" data-scan="${r.id}">Scan only</button><button class="btn sm primary" data-go="${r.id}">Protect</button><button class="btn sm ghost" data-more="${r.id}">⋯</button></div></td></tr>`).join('')}</tbody></table></div>`;
  for (const b of $$('[data-go],[data-scan]', list)) b.onclick = guard(async () => { const r = await api(`/api/repos/${b.dataset.go || b.dataset.scan}/protect`, { body: { mode: b.dataset.scan ? 'scan' : 'fix' } }); location.hash = `#/job/${r.job}`; });
  for (const b of $$('[data-more]', list)) b.onclick = () => repoSettings(repos.find((r) => r.id === b.dataset.more));
};
function connectWizard() {
  const d = modal('Connect GitHub or GitLab', h`<div class="row"><label class="check"><input type="radio" name="forge" value="github" checked> GitHub</label><label class="check"><input type="radio" name="forge" value="gitlab"> GitLab</label></div>
    <label class="f">Personal access / project token<input name="token" type="password" required autocomplete="off" placeholder="ghp_… or glpat-…"><span class="xs muted">Needs repo read/write + pull/merge request scope. Stored post-quantum encrypted; never shown again.</span></label>
    <label class="f">Self-hosted API URL (optional)<input name="api_base" placeholder="https://gitlab.mycorp.com/api/v4 or https://ghe.mycorp.com/api/v3"></label><div id="pick"></div>`, { submit: 'Find repositories', onSubmit: async (data, dlg) => {
    if (!dlg._repos) {
      const r = await api('/api/forge/discover', { body: data }); dlg._repos = r.repos; dlg._data = data;
      $('#pick', dlg).innerHTML = h`<div class="row spread"><b class="small">Signed in as ${r.user} · ${r.repos.length} repositories</b><input id="flt" placeholder="Filter…" class="small"></div>
        <div class="repo-pick">${raw(r.repos.map((x, i) => h`<label data-n="${x.name.toLowerCase()}"><input type="checkbox" value="${i}"> <span><b>${x.name}</b> <span class="xs muted">${x.language || ''} ${x.private ? '· private' : ''} · ${x.default_branch}</span></span></label>`).join(''))}</div>
        <label class="check"><input type="checkbox" name="protectNow" checked> Start protecting immediately</label>`;
      $('#flt', dlg).oninput = (e) => { for (const l of $$('.repo-pick label', dlg)) l.hidden = !l.dataset.n.includes(e.target.value.toLowerCase()); };
      $('.df .primary', dlg).textContent = 'Import selected';
      return true;
    }
    const sel = $$('.repo-pick input:checked', dlg).map((c) => dlg._repos[+c.value]);
    if (!sel.length) throw new Error('Select at least one repository');
    await api('/api/repos', { body: { forge: dlg._data.forge, token: dlg._data.token, api_base: dlg._data.api_base || undefined, repos: sel, protectNow: data.protectNow } });
    toast(`${sel.length} repositories imported${data.protectNow ? ' — crew dispatched' : ''}`); route();
  } });
  return d;
}
function addLocal() {
  modal('Add a local folder', h`<p class="small muted">For on-prem or air-gapped legacy code. The folder must be mounted into the GuardianAngel container (see README, <span class="mono">/repos</span>). Fixes are delivered as a downloadable patch.</p>
    <label class="f">Name<input name="name" required></label><label class="f">Path inside the container<input name="url" required placeholder="/repos/billing-legacy"></label><label class="f">Test command (optional)<input name="test_cmd" placeholder="auto-detected"></label>`, { submit: 'Add', onSubmit: async (d) => { await api('/api/repos', { body: { forge: 'local', ...d } }); route(); } });
}
function repoSettings(r) {
  modal(r.name, h`<label class="f">Install command<input name="install_cmd" value="${r.install_cmd || ''}" placeholder="auto-detected"></label><label class="f">Test command<input name="test_cmd" value="${r.test_cmd || ''}" placeholder="auto-detected"></label>
    <label class="f">Default branch<input name="default_branch" value="${r.default_branch}"></label><label class="f">Replace token<input name="token" type="password" autocomplete="off"></label>
    <div class="row"><button type="button" class="btn sm" id="wh" ${r.forge === 'local' ? 'disabled' : ''}>Install webhook (scan on push & PR)</button><button type="button" class="btn sm danger" id="del">Remove</button></div>`, { onSubmit: async (d) => { if (!d.token) delete d.token; await api(`/api/repos/${r.id}`, { method: 'PUT', body: d }); toast('Saved'); route(); } });
  $('#wh').onclick = guard(async () => { await api(`/api/repos/${r.id}/webhook`, { body: {} }); toast('Webhook installed'); });
  $('#del').onclick = guard(async () => { if (!confirm(`Remove ${r.name}?`)) return; await api(`/api/repos/${r.id}`, { method: 'DELETE' }); $('#dlg').close(); route(); });
}

// ---- Job detail (live) ----
const STAGES = [['scout', 'Scout', 'maps the app'], ['baseline', 'Verifier', 'records behaviour'], ['scan', 'Sentinel', 'scans'], ['triage', 'Triage', 'ranks risk'], ['fix', 'Medic', 'writes fixes'], ['verify', 'Verifier', 'proves no breakage'], ['pr', 'Herald', 'opens PR/MR']];
VIEWS.job = async (m, jid) => {
  const j = await api(`/api/jobs/${jid}`);
  const idx = STAGES.findIndex((s) => s[0] === j.stage); const done = j.stage === 'done';
  const s = j.summary; const before = s.recon;
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">Crew run · ${j.forge}</div><h1>${j.repo}</h1><p>${s.trigger || 'manual'} · ${s.mode === 'scan' ? 'scan only' : 'find → fix → verify → PR'} · started ${fmt.ago(j.created)}${s.durationSec ? ` · took ${s.durationSec}s` : ''}</p></div>
    <div class="row">${raw(statusChip(j.status))}${s.pr ? raw(h`<a class="btn halo" href="${s.pr.url}" target="_blank" rel="noopener">Review ${j.forge === 'gitlab' ? 'MR' : 'PR'} #${s.pr.number}</a>`) : ''}${j.status === 'patch-ready' ? raw(`<a class="btn" href="/api/jobs/${esc(jid)}/patch">Download patch</a>`) : ''}${j.signed ? raw(`<button class="btn" id="rep">Signed report</button>`) : ''}</div></div>
    <div class="card"><div class="crew">${raw(STAGES.map(([k, n, r], i) => `<div class="agent ${done || i < idx ? 'done' : i === idx && j.status === 'running' ? 'active' : ''}"><div class="avatar"><svg class="ring" viewBox="0 0 62 62"><circle cx="31" cy="31" r="29"/></svg>${n[0]}</div><div class="name">${n}</div><div class="role">${r}</div></div>`).join(''))}</div></div>
    <div class="grid g2 mt" id="jg"></div>`;
  const g = $('#jg');
  const fixed = j.findings.filter((f) => f.status === 'fixed').length;
  g.innerHTML = h`<div class="card"><div class="card-head"><h3>Live log</h3><span class="xs muted">streams as agents work</span></div><div class="timeline" id="tl">${raw(j.events.map(tl).join(''))}</div></div>
    <div class="card"><div class="card-head"><h3>What the crew learned</h3></div>
      ${raw(before ? h`<dl class="kv"><dt>Stack</dt><dd>${Object.entries(before.languages).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) => `${k} (${v})`).join(', ') || '—'}</dd><dt>Strategy</dt><dd>${before.strategy === 'legacy-safe' ? raw('<span class="chip halo">Legacy-safe</span> minimal bumps, every change verified') : 'Standard'}</dd>
        <dt>Legacy signals</dt><dd>${before.legacySignals.length ? before.legacySignals.join(' · ') : 'none'}</dd><dt>Tests</dt><dd>${before.testFiles} test files · <span class="mono">${s.commands?.testCmd || 'none detected'}</span></dd><dt>Feature map</dt><dd>${s.features?.routes ?? 0} routes · ${s.features?.exports ?? 0} exports</dd></dl>` : '<p class="muted">Scout is looking…</p>')}
      ${raw(s.total != null ? h`<div class="evidence mt"><div><div class="eyebrow">Found</div><b>${s.total}</b> unique findings</div><div class="arrow">→</div><div class="side-b"><div class="eyebrow">Fixed & verified</div><b>${fixed}</b></div></div>` : '')}
      ${raw(s.brief ? h`<p class="small mt">${s.brief}</p>` : '')}</div>`;
  if (j.findings.length) {
    const t = document.createElement('div'); t.className = 'card mt';
    t.innerHTML = h`<div class="card-head"><h3>Findings</h3><span class="small muted">ranked by risk</span></div><div class="table-wrap"><table><thead><tr><th>Risk</th><th>Severity</th><th>Finding</th><th>Where</th><th>Outcome</th></tr></thead><tbody>${raw(j.findings.slice(0, 300).map((f) => h`<tr><td class="num mono">${f.risk}</td><td>${raw(sev(f.severity))}</td><td>${f.title}<div class="xs muted">${f.cve || f.rule} · ${f.tool}</div></td><td class="small mono">${f.package ? `${f.package}@${f.installed}` : `${f.file}:${f.line}`}${f.fixed ? raw(h`<div class="xs muted">fixed in ${f.fixed}</div>`) : ''}</td><td class="small">${raw(outcome(f))}</td></tr>`).join(''))}</tbody></table></div>`;
    m.append(t);
  }
  const r = $('#rep'); if (r) r.onclick = guard(async () => { const x = await api(`/api/jobs/${jid}/report`); modal('Signed remediation report', h`<p class="small">${x.signature.valid ? raw('<span class="chip ok">Signature valid</span>') : raw('<span class="chip sev sev-critical">Signature INVALID</span>')} ${x.signature.alg} over ${x.signature.over}</p><pre class="code">${JSON.stringify(x.report, null, 2).slice(0, 20000)}</pre><div class="row spread"><span class="xs muted">Public key (ML-DSA-65)</span><button type="button" class="btn sm" id="copy-rk">Copy</button></div><pre class="keybox" tabindex="0">${x.signature.publicKey}</pre>`, { wide: true }); $('#copy-rk').onclick = guard(async () => { await navigator.clipboard.writeText(x.signature.publicKey); toast('Public key copied'); }); });
};
const outcome = (f) => f.status === 'fixed' ? h`<span class="chip ok">fixed</span><div class="xs muted">${f.fix?.title || ''}</div>` : f.status === 'rejected' ? h`<span class="chip sev sev-high">withheld</span><div class="xs muted">${(f.fix?.why || [])[0] || 'broke behaviour'}</div>` : f.status === 'advisory' ? h`<span class="chip">needs human</span><div class="xs muted">${f.fix?.reason || ''}</div>` : '<span class="chip">open</span>';
const tl = (e) => h`<div class="tl ${e.level}"><span class="t">${fmt.time(e.ts)}</span><span class="who">${e.agent}</span><span class="msg">${e.msg}</span></div>`;

// ---- Crew ----
VIEWS.crew = async (m) => {
  const [agents, skills, runs, pol] = await Promise.all([api('/api/agents'), api('/api/skills'), api('/api/runs'), api('/api/policy')]);
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">Crew</div><h1>Agents, skills and runs</h1><p>Six built-in agents run the remediation pipeline. Add your own agents with skills and approved MCP tools; every model call goes through the gateway's guardrails and budgets.</p></div><div class="row"><button class="btn" id="ns">New skill</button><button class="btn primary" id="na">New agent</button></div></div>
    ${raw(!pol.defaultAgentModel ? '<div class="banner">No agent model set. Dependency fixes still work (they need no AI). Set a default agent model under <a href="#/trust">Trust → Policy</a> to enable AI code patches, triage briefs and custom agents.</div>' : '')}
    <div class="grid g3">${raw(agents.map((a) => h`<div class="card"><div class="row"><div class="agent"><div class="avatar"><svg class="ring" viewBox="0 0 62 62"><circle cx="31" cy="31" r="29"/></svg>${a.name[0]}</div></div><div><h3>${a.name}</h3><div class="xs muted">${a.builtin ? 'built-in · ' + a.role : 'custom'} · ${a.model || pol.defaultAgentModel || 'no model'}</div></div></div>
      <p class="small mt">${a.description}</p><div class="row">${raw(a.skills.map((s) => h`<span class="chip watch">${s}</span>`).join(''))}${raw(a.tools.map((s) => h`<span class="chip">${s}</span>`).join(''))}</div>
      <div class="row spread mt"><span class="xs muted">spent ${fmt.money(a.spent)} of ${fmt.money(a.budget)}</span><span class="row"><button class="btn sm" data-edit="${a.id}">Edit</button>${a.builtin ? '' : raw(h`<button class="btn sm primary" data-run="${a.id}">Run</button>`)}</span></div></div>`).join(''))}</div>
    <h2 class="sec">Skills</h2><div class="table-wrap"><table><thead><tr><th>Skill</th><th>Description</th><th>Version</th><th></th></tr></thead><tbody>${raw(skills.map((s) => h`<tr><td class="mono">${s.name}</td><td class="small">${s.description}</td><td>v${s.version}</td><td class="num"><button class="btn sm" data-skill="${s.name}">Edit</button></td></tr>`).join(''))}</tbody></table></div>
    <h2 class="sec">Recent runs</h2>${raw(runs.length ? `<div class="table-wrap"><table><thead><tr><th>Agent</th><th>Input</th><th>Status</th><th class="num">Cost</th><th>When</th></tr></thead><tbody>${runs.map((r) => h`<tr><td>${r.agent}</td><td class="small">${String(r.input).slice(0, 90)}</td><td>${raw(statusChip(r.status))}</td><td class="num">${fmt.money(r.cost)}</td><td class="small">${fmt.ago(r.started)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">No runs yet.</p>')}`;
  $('#na').onclick = () => agentForm({}, skills, pol); $('#ns').onclick = () => skillForm({});
  for (const b of $$('[data-edit]', m)) b.onclick = () => agentForm(agents.find((a) => a.id === b.dataset.edit), skills, pol);
  for (const b of $$('[data-skill]', m)) b.onclick = () => skillForm(skills.find((s) => s.name === b.dataset.skill));
  for (const b of $$('[data-run]', m)) b.onclick = () => runForm(agents.find((a) => a.id === b.dataset.run));
};
function agentForm(a, skills, pol) {
  modal(a.id ? `Edit ${a.name}` : 'New agent', h`<label class="f">Name<input name="name" value="${a.name || ''}" required ${a.builtin ? 'readonly' : ''}></label><label class="f">What it does<input name="description" value="${a.description || ''}"></label>
    <label class="f">Model alias<input name="model" value="${a.model || ''}" placeholder="${pol.defaultAgentModel || 'e.g. claude-sonnet'}"></label><label class="f">Instructions<textarea name="system">${a.system || ''}</textarea></label>
    <label class="f">Skills (comma-separated)<input name="skills" value="${(a.skills || []).join(', ')}" placeholder="${skills.map((s) => s.name).slice(0, 3).join(', ')}"></label>
    <label class="f">Allowed MCP tools (server__tool or server__*)<input name="tools" value="${(a.tools || []).join(', ')}"></label>
    <div class="grid g2"><label class="f">Max steps<input name="max_steps" type="number" value="${a.max_steps || 8}"></label><label class="f">Budget (USD)<input name="budget" type="number" step="0.01" value="${a.budget ?? 1}"></label></div>`, { onSubmit: async (d) => { await api('/api/agents', { body: { ...d, id: a.id } }); route(); } });
}
function skillForm(s) {
  modal(s.name ? `Skill · ${s.name}` : 'New skill', h`<label class="f">Name (kebab-case)<input name="name" value="${s.name || ''}" required ${s.name ? 'readonly' : ''}></label><label class="f">Description<input name="description" value="${s.description || ''}"></label><label class="f">SKILL.md body<textarea name="body" rows="12">${s.body || ''}</textarea></label>`, { onSubmit: async (d) => { await api('/api/skills', { body: d }); route(); } });
}
function runForm(a) {
  const d = modal(`Run ${a.name}`, h`<label class="f">Task<textarea name="input" required></textarea></label><div id="out"></div>`, { submit: 'Run', onSubmit: async (data, dlg) => {
    $('#out', dlg).innerHTML = '<p class="muted small">Working…</p>';
    const r = await api(`/api/agents/${a.id}/run`, { body: data });
    $('#out', dlg).innerHTML = h`<p>${raw(statusChip(r.status))} <span class="xs muted">${fmt.money(r.cost)}</span></p><pre class="code">${r.output}</pre><div class="xs muted">${r.steps.filter((s) => s.kind === 'tool').map((s) => '🔧 ' + s.name).join('  ')}</div>`;
    return true;
  } });
  return d;
}

// ---- Gateway ----
VIEWS.gateway = async (m, tab = 'providers') => {
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">AI gateway</div><h1>One endpoint for every model</h1><p>OpenAI-compatible: point any SDK at <span class="mono">${location.origin}/v1</span> with a GuardianAngel key. PII is pseudonymised before it leaves, secrets are blocked, spend is capped per key.</p></div></div>
    <div class="tabs" role="tablist">${raw(['providers', 'routes', 'keys', 'guardrails', 'playground', 'spend'].map((t) => `<button role="tab" aria-selected="${t === tab}" data-t="${t}">${t[0].toUpperCase() + t.slice(1)}</button>`).join(''))}</div><div id="tab"></div>`;
  for (const b of $$('[data-t]', m)) b.onclick = () => { location.hash = `#/gateway/${b.dataset.t}`; };
  await GW[tab]($('#tab'));
  applyDims(m);
};
const GW = {};
GW.providers = async (el) => {
  const [ps, presets, rts] = await Promise.all([api('/api/providers'), api('/api/presets'), api('/api/routes')]);
  window.__routes = rts;
  el.innerHTML = h`<div class="row end mb"><button class="btn primary" id="add">Add provider</button></div>${raw(ps.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Endpoint</th><th>Privacy</th><th>Key</th><th></th></tr></thead><tbody>${ps.map((p) => h`<tr><td><b>${p.name}</b></td><td>${presets[p.kind]?.label || p.kind}</td><td class="small mono">${p.base_url}</td><td>${raw(p.zero_retention ? '<span class="chip ok">zero retention</span>' : '')} ${p.region ? raw(h`<span class="chip">${p.region}</span>`) : ''}</td><td>${raw(p.has_key ? '<span class="chip ok">sealed</span>' : '<span class="chip">none</span>')}</td><td class="num"><button class="btn sm" data-ed="${p.id}">Edit</button> <button class="btn sm danger" data-del="${p.id}">Delete</button></td></tr>`).join('')}</tbody></table></div>` : '<div class="card empty"><h3>No providers yet</h3><p>Add OpenAI, Anthropic, Gemini, Azure, Bedrock, Groq, Mistral, a local Ollama/LM Studio, or any OpenAI-compatible endpoint.</p></div>')}`;
  const LOCAL = (k) => !!presets[k]?.local || k === 'custom';
  const form = (p = {}) => {
    const d = modal(p.id ? `Edit ${p.name}` : 'Add provider', h`<label class="f">Type<select name="kind">${raw(Object.entries(presets).map(([k, v]) => `<option value="${k}" ${p.kind === k ? 'selected' : ''}>${esc(v.label)}</option>`).join(''))}</select></label>
    <label class="f">Name<input name="name" value="${p.name || ''}" required placeholder="openai-prod"></label><label class="f">Base URL<input name="base_url" value="${p.base_url || ''}" placeholder="preset default"></label>
    <label class="f">API key ${p.has_key ? '(leave blank to keep)' : ''}<input name="api_key" type="password" autocomplete="off" placeholder="Not needed for LM Studio / Ollama · Bedrock: ACCESS_KEY:SECRET_KEY[:SESSION]"></label>
    <div class="grid g2"><label class="f">Data region<input name="region" value="${p.region || ''}" placeholder="ca, us, eu…"></label><label class="f">Azure API version<input name="apiVersion" placeholder="2024-10-21"></label></div>
    <label class="check"><input type="checkbox" name="zero_retention" ${p.zero_retention ? 'checked' : ''}> Contracted zero data retention</label>
    <div class="card" id="conn"><div class="row spread"><b>Connection &amp; models</b><button type="button" class="btn sm" id="probe">Test connection</button></div><div id="probe-out" class="small muted">Models are discovered from the address above.</div></div>`, {
      wide: true,
      onSubmit: async (v) => {
        const r = await api('/api/providers', { body: { ...v, id: p.id, extra: { apiVersion: v.apiVersion || undefined } } });
        const pick = $$('input[name^="m:"]', d).filter((c) => c.checked).map((c) => c.name.slice(2));
        let msg = 'Provider saved — key sealed with ML-KEM-768 + X25519';
        if (pick.length) { const rr = await api(`/api/providers/${r.id}/routes`, { body: { models: pick } }); if (rr.created.length) msg += ` · routes added: ${rr.created.join(', ')}`; }
        toast(msg); route();
      },
    });
    const fv = () => Object.fromEntries(new FormData($('form', d)));
    const out = $('#probe-out', d);
    let seq = 0;
    const target = () => { const v = fv(); return { id: p.id, kind: v.kind, base_url: v.base_url, api_key: v.api_key || undefined, extra: { apiVersion: v.apiVersion || undefined } }; };
    const render = (r) => {
      if (!r.ok) { out.innerHTML = h`<p class="err">Could not connect.</p>${r.tried.map((t) => raw(h`<p class="xs"><span class="mono">${t.base}</span> — ${t.error}</p>`))}`; return; }
      const local = LOCAL(fv().kind);
      const head = h`<p><span class="chip ok">connected</span> <span class="mono small">${r.base}</span> · ${r.ms} ms · ${r.models.length} model${r.models.length === 1 ? '' : 's'}${r.changed ? raw(' · <b>address updated</b> (saved with the provider)') : ''}</p>`;
      if (!r.listable) { out.innerHTML = head + '<p class="xs muted">This provider does not list deployments with an inference key: add routes with the exact deployment / model id.</p>'; return; }
      if (!r.models.length) { out.innerHTML = head + h`<p class="xs muted">No models yet. ${local ? 'Download one in LM Studio / pull one with "ollama pull <model>", then test again.' : ''}</p>`; return; }
      const routed = new Set(p.id ? (window.__routes || []).filter((x) => x.provider_id === p.id).map((x) => x.upstream) : []);
      out.innerHTML = head + h`<p class="xs muted">Tick models to create a gateway route for each when you save (alias = model id; rename later under Routes).${local ? ' Load puts a model in memory now so the first request is fast.' : ''}</p>
        <div class="table-wrap"><table><thead><tr><th></th><th>Model</th><th>Type</th><th>State</th><th class="num">Context</th><th></th></tr></thead><tbody>${r.models.map((m) => raw(h`<tr>
          <td><input type="checkbox" name="m:${m.id}" ${raw(routed.has(m.id) ? 'disabled title="already routed"' : '')} aria-label="Create route for ${m.id}"></td>
          <td><span class="mono small">${m.id}</span>${m.name && m.name !== m.id ? raw(h`<br><span class="xs muted">${m.name}</span>`) : ''}</td>
          <td class="small">${m.type || ''}</td>
          <td>${raw(m.loaded === true ? '<span class="chip ok">loaded</span>' : m.loaded === false ? '<span class="chip">on disk</span>' : '')}</td>
          <td class="num small">${m.context ? Number(m.context).toLocaleString() : ''}</td>
          <td class="num"><div class="row end">${raw(local && m.loaded === false ? h`<button type="button" class="btn sm" data-load="${m.id}">Load</button>` : '')}${raw(m.type !== 'embeddings' ? h`<button type="button" class="btn sm" data-test="${m.id}">Test</button>` : '')}</div></td></tr>`))}</tbody></table></div><div id="probe-res" class="small"></div>`;
      for (const b of $$('[data-load]', out)) b.onclick = guard(async () => {
        b.disabled = true; b.textContent = 'Loading…';
        try { const x = await api('/api/providers/load', { body: { ...target(), model: b.dataset.load } }); toast(`${b.dataset.load} loaded in ${(x.ms / 1000).toFixed(1)} s`); probe(); }
        finally { b.disabled = false; b.textContent = 'Load'; }
      });
      for (const b of $$('[data-test]', out)) b.onclick = guard(async () => {
        const res = $('#probe-res', out); b.disabled = true; res.innerHTML = h`<p class="muted">Sending a test prompt to ${b.dataset.test}… (a model that is not loaded yet can take a while)</p>`;
        try { const x = await api('/api/providers/test', { body: { ...target(), model: b.dataset.test } });
          res.innerHTML = x.ok ? h`<p><span class="chip ok">works</span> ${b.dataset.test} answered in ${(x.ms / 1000).toFixed(1)} s: <span class="mono">${x.reply || '(empty reply)'}</span></p>` : h`<p class="err">${b.dataset.test} failed: ${x.error}</p>`; }
        finally { b.disabled = false; }
      });
    };
    const probe = guard(async () => {
      const my = ++seq; out.innerHTML = '<p class="muted">Connecting…</p>';
      const r = await api('/api/providers/discover', { body: target() });
      if (my !== seq) return;
      if (r.ok && r.changed) $('input[name=base_url]', d).value = r.base; // auto-fix e.g. localhost → host.docker.internal, missing /v1
      render(r);
    });
    $('#probe', d).onclick = probe;
    const sel = $('select[name=kind]', d), nm = $('input[name=name]', d), bu = $('input[name=base_url]', d);
    const onKind = () => { bu.placeholder = presets[sel.value]?.base || 'https://…/v1'; if (!p.id && (!nm.value || Object.keys(presets).includes(nm.value))) nm.value = sel.value; if (LOCAL(sel.value) || p.id) probe(); };
    sel.onchange = () => { if (!p.id) bu.value = ''; onKind(); };
    bu.onchange = probe; $('input[name=api_key]', d).onchange = probe;
    if (p.id || LOCAL(sel.value)) onKind(); else bu.placeholder = presets[sel.value]?.base || '';
  };
  $('#add').onclick = () => form();
  for (const b of $$('[data-ed]', el)) b.onclick = () => form(ps.find((p) => p.id === b.dataset.ed));
  for (const b of $$('[data-del]', el)) b.onclick = guard(async () => { if (confirm('Delete provider and its routes?')) { await api(`/api/providers/${b.dataset.del}`, { method: 'DELETE' }); route(); } });
};
GW.routes = async (el) => {
  const [rs, ps] = await Promise.all([api('/api/routes'), api('/api/providers')]);
  el.innerHTML = h`<p class="small muted">A model alias maps to one or more deployments. Lower order is tried first; on 429/5xx/timeouts the next one is used automatically.</p><div class="row end"><button class="btn primary" id="add" ${ps.length ? '' : 'disabled'}>Add route</button></div><br>
    ${raw(rs.length ? `<div class="table-wrap"><table><thead><tr><th>Alias</th><th>Order</th><th>Provider</th><th>Upstream model</th><th class="num">$ / 1M in</th><th class="num">$ / 1M out</th><th></th></tr></thead><tbody>${rs.map((r) => h`<tr><td class="mono"><b>${r.alias}</b></td><td>${r.ord}</td><td>${r.provider}</td><td class="mono small">${r.upstream}</td><td class="num">${r.in_cost}</td><td class="num">${r.out_cost}</td><td class="num"><button class="btn sm danger" data-del="${r.id}">Remove</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No routes.</p>')}`;
  $('#add').onclick = () => modal('Add route', h`<label class="f">Alias your apps will call<input name="alias" required placeholder="smart, fast, claude-sonnet…"></label><label class="f">Provider<select name="provider_id">${raw(ps.map((p) => h`<option value="${p.id}">${p.name}</option>`).join(''))}</select></label>
    <label class="f">Upstream model / deployment<input name="upstream" required placeholder="exact model id at the provider"></label><div class="grid g3"><label class="f">Order<input name="ord" type="number" value="0"></label><label class="f">$/1M input<input name="in_cost" type="number" step="0.001" value="0"></label><label class="f">$/1M output<input name="out_cost" type="number" step="0.001" value="0"></label></div>
    <p class="xs muted">Prices are yours to enter — GuardianAngel does not guess provider pricing.</p>`, { onSubmit: async (d) => { await api('/api/routes', { body: d }); route(); } });
  for (const b of $$('[data-del]', el)) b.onclick = guard(async () => { await api(`/api/routes/${b.dataset.del}`, { method: 'DELETE' }); route(); });
};
const PROFILE_OPTS = [['strict', 'Strict — pseudonymise PII, block secrets & injection'], ['balanced', 'Balanced — pseudonymise PII, redact secrets, flag injection'], ['observe', 'Observe — redact secrets, log only']];
GW.keys = async (el) => {
  const mgr = canManage();
  const [ks, teams, gr, users, sec] = await Promise.all([api('/api/keys'), api('/api/teams'), api('/api/guardrails'), ME.role === 'admin' ? api('/api/users') : Promise.resolve([]), api('/api/security')]);
  el.innerHTML = h`<div class="row end"><button class="btn primary" id="add">Create key</button></div><br>${raw(ks.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Key</th><th>Guardrails</th><th>Models</th><th>Budget</th><th>Limits</th><th></th></tr></thead><tbody>${ks.map((k) => h`<tr><td><b>${k.name}</b><div class="xs muted">${k.owner}${k.team_name ? ' · ' + k.team_name : k.team ? ' · ' + k.team : ''}</div>${raw(k.expires ? h`<div class="xs muted">${k.expires < Date.now() ? 'expired' : 'expires ' + new Date(k.expires).toLocaleDateString()}</div>` : '')}</td><td class="mono small">${k.prefix}…</td>
    <td><span class="chip watch">${k.profile}</span> ${raw(list(k.guardrails).map((g) => h`<span class="chip">${g}</span>`).join(' '))}</td><td class="small">${list(k.models).join(', ') || 'all'}</td><td class="budget-cell">${raw(meter(k.spent, k.budget, k.budget_period))}</td><td class="small">${k.rpm} rpm · ${fmt.num(k.tpm)} tpm</td>
    <td class="num"><div class="row end">${k.revoked ? raw('<span class="chip">revoked</span>') : raw(mgr ? h`<button class="btn sm" data-ed="${k.id}">Edit</button><button class="btn sm danger" data-rv="${k.id}">Revoke</button>` : '')}</div></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No keys yet.</p>')}`;
  const form = (k) => h`<label class="f">Name<input name="name" required value="${k?.name || ''}" placeholder="support-bot-prod"></label>
    ${raw(!k && ME.role === 'admin' ? h`<label class="f">Owner<select name="owner">${raw(users.filter((u) => !u.disabled).map((u) => h`<option value="${u.email}" ${u.email === ME.email ? 'selected' : ''}>${u.email}</option>`).join(''))}</select></label>` : '')}
    ${raw(mgr ? h`<label class="f">Team — its budget and model list also apply${raw(teamSelect(teams, k?.team_id || ''))}</label>` : '')}
    <label class="f">Guardrail profile<select name="profile">${raw(PROFILE_OPTS.map(([v, l]) => h`<option value="${v}" ${v === (k?.profile || 'strict') ? 'selected' : ''}>${l}</option>`).join(''))}</select></label>
    ${raw(ruleChecks(gr.rules, list(k?.guardrails)))}
    <label class="f">Allowed model aliases (blank = all)<input name="models" value="${list(k?.models).join(', ')}"></label><label class="f">Allowed MCP tools (blank = all approved)<input name="mcp_tools" value="${list(k?.mcp_tools).join(', ')}" placeholder="github__*, jira__create_issue"></label>
    <div class="grid g2"><label class="f">Budget USD (0 = none)<input name="budget" type="number" min="0" step="0.01" value="${k ? k.budget : mgr ? 25 : Math.min(10, sec.devKeyBudgetCap || 10)}"></label><label class="f">Budget period${raw(periodSelect(k?.budget_period))}</label></div>
    ${raw(!mgr && sec.devKeyBudgetCap ? h`<p class="xs muted">Your keys can have a budget of up to ${fmt.money(sec.devKeyBudgetCap)}.</p>` : '')}
    <div class="grid g2"><label class="f">Requests/min<input name="rpm" type="number" min="1" value="${k?.rpm ?? 60}"></label><label class="f">Tokens/min<input name="tpm" type="number" min="1" value="${k?.tpm ?? 100000}"></label></div>
    ${raw(k ? '' : h`<label class="f">Expires in days ${sec.maxKeyDays ? `(policy: at most ${sec.maxKeyDays})` : '(0 = never)'}<input name="expiresDays" type="number" min="0" ${sec.maxKeyDays ? raw(`max="${sec.maxKeyDays}"`) : ''} value="${sec.maxKeyDays ? Math.min(90, sec.maxKeyDays) : 90}"></label>`)}`;
  const body = (d) => ({ ...d, guardrails: chosenRules(d), expiresDays: +d.expiresDays || 0 });
  $('#add').onclick = () => modal('Create virtual key', form(null),
  { submit: 'Create', onSubmit: async (d) => { const r = await api('/api/keys', { body: body(d) }); setTimeout(() => modal('Copy your key now', h`<p class="small">${r.note}</p><pre class="code">${r.key}</pre><p class="small">Use it like an OpenAI key:</p><pre class="code">base_url = "${location.origin}/v1"\napi_key  = "${r.key}"\n\n# MCP clients: ${location.origin}/mcp  (Authorization: Bearer …)</pre>`), 50); route(); } });
  for (const b of $$('[data-ed]', el)) b.onclick = () => { const k = ks.find((x) => x.id === b.dataset.ed); modal(`Edit ${k.name}`, form(k), { onSubmit: async (d) => { await api(`/api/keys/${k.id}`, { method: 'PUT', body: body(d) }); toast('Key updated'); route(); } }); };
  for (const b of $$('[data-rv]', el)) b.onclick = guard(async () => { if (confirm('Revoke this key?')) { await api(`/api/keys/${b.dataset.rv}/revoke`, { body: {} }); route(); } });
};
GW.guardrails = async (el) => {
  const mgr = canManage();
  const g = await api('/api/guardrails');
  const actionChip = (a) => h`<span class="chip ${a === 'block' ? 'sev sev-high flag' : a === 'redact' ? 'watch' : ''}">${a}</span>`;
  el.innerHTML = h`<p class="small muted">Every request first passes the key's built-in profile (PII pseudonymised, credentials and prompt injection handled per profile). Custom rules below run on top: <b>always-on</b> rules apply to every key; <b>opt-in</b> rules apply only to keys or teams that select them.</p>
    <div class="grid g3 mb">${raw(Object.entries(g.profiles).map(([n, p]) => h`<div class="card flat"><div class="card-head"><h3>${n}</h3><span class="chip watch">built-in</span></div><dl class="kv small"><dt>PII</dt><dd>${p.pii}</dd><dt>Credentials</dt><dd>${p.secrets}</dd><dt>Prompt injection</dt><dd>${p.injection}${p.injectionThreshold < 99 ? ` (score ≥ ${p.injectionThreshold})` : ''}</dd></dl></div>`).join(''))}</div>
    <div class="card mb"><div class="card-head"><h3>Custom rules</h3>${raw(mgr ? '<button class="btn primary sm" id="add">Add rule</button>' : '')}</div>
    ${raw(g.rules.length ? `<div class="table-wrap"><table><thead><tr><th>Rule</th><th>Matches</th><th>Action</th><th>Applies to</th><th>Scope</th><th class="num">Hits · 30d</th><th></th></tr></thead><tbody>${g.rules.map((r) => h`<tr${raw(r.enabled ? '' : ' class="muted"')}><td><b class="mono">${r.name}</b>${raw(r.message ? h`<div class="xs muted">${r.message}</div>` : '')}${raw(r.enabled ? '' : ' <span class="chip">off</span>')}</td>
      <td class="small"><span class="xs muted">${r.kind === 'keywords' ? 'keywords' : 'regex'}</span><div class="mono xs clip">${r.kind === 'keywords' ? r.pattern.split('\n').join(', ') : r.pattern}</div></td><td>${raw(actionChip(r.action))}</td><td class="small">${{ input: 'prompts', output: 'replies', both: 'prompts & replies' }[r.stage]}</td>
      <td class="small">${r.default_on ? 'always on' : 'opt-in'}</td><td class="num">${r.hits30d}</td><td class="num">${raw(mgr ? h`<div class="row end"><button class="btn sm" data-ed="${r.id}">Edit</button><button class="btn sm danger" data-del="${r.id}">Delete</button></div>` : '')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty"><h3>No custom rules yet</h3><p>Block banned topics or project code names, redact internal identifiers, or flag risky phrases in prompts and replies.</p></div>')}</div>
    <form class="card form" id="try"><div class="card-head"><h3>Test the guardrails</h3><span class="xs muted">Dry run — no model is called and nothing is logged</span></div>
      <div class="grid g3"><label class="f">Check as<select name="stage"><option value="input">Prompt (input)</option><option value="output">Model reply (output)</option></select></label><label class="f">Profile<select name="profile">${raw(PROFILE_OPTS.map(([v]) => `<option>${v}</option>`).join(''))}</select></label><label class="f">Include opt-in rules<input name="optIn" placeholder="rule-a, rule-b"></label></div>
      <label class="f">Text<textarea name="text" required placeholder="Paste a prompt or reply to see which rules fire"></textarea></label><div class="row"><button class="btn primary">Run test</button></div><div id="tryout" aria-live="polite"></div></form>`;
  $('#try').onsubmit = guard(async (e) => { e.preventDefault(); const d = Object.fromEntries(new FormData(e.target)); const r = await api('/api/guardrails/test', { body: d });
    $('#tryout').innerHTML = h`${raw(r.blocked ? h`<div class="banner danger"><b>Blocked</b>&nbsp;by ${r.blocked}${r.message ? ' — ' + r.message : ''}</div>` : '<div class="banner"><b>Allowed</b></div>')}<dl class="kv small"><dt>Custom rules matched</dt><dd>${r.hits.join(', ') || 'none'}</dd>${raw(r.pii ? h`<dt>PII kept private</dt><dd>${Object.entries(r.pii).map(([k, v]) => `${k} × ${v}`).join(', ') || 'none'}</dd><dt>Credentials</dt><dd>${r.secrets.join(', ') || 'none'}</dd><dt>Injection score</dt><dd>${r.injection}</dd>` : '')}</dl><div class="eyebrow mt">What the ${r.stage === 'output' ? 'caller' : 'provider'} would see</div><pre class="code">${r.text}</pre>`; });
  const form = (r = {}) => modal(r.id ? `Edit ${r.name}` : 'Add guardrail rule', h`<label class="f">Name<input name="name" required pattern="[a-z0-9][a-z0-9\\-]{1,40}" value="${r.name || ''}" placeholder="no-project-codenames"></label>
    <div class="grid g3"><label class="f">Match<select name="kind"><option value="keywords" ${r.kind !== 'regex' ? 'selected' : ''}>Keywords / phrases</option><option value="regex" ${r.kind === 'regex' ? 'selected' : ''}>Regular expression</option></select></label>
      <label class="f">Action<select name="action">${raw([['block', 'Block the request'], ['redact', 'Redact the match'], ['flag', 'Flag only (log)']].map(([v, l]) => h`<option value="${v}" ${v === (r.action || 'block') ? 'selected' : ''}>${l}</option>`).join(''))}</select></label>
      <label class="f">Check<select name="stage">${raw([['input', 'Prompts'], ['output', 'Model replies'], ['both', 'Both']].map(([v, l]) => h`<option value="${v}" ${v === (r.stage || 'input') ? 'selected' : ''}>${l}</option>`).join(''))}</select></label></div>
    <label class="f">Pattern<textarea name="pattern" required placeholder="Keywords: one per line or comma-separated (whole words, any case). Regex: a JavaScript pattern, case-insensitive.">${r.pattern || ''}</textarea></label>
    <label class="f">Message shown when blocked (optional)<input name="message" value="${r.message || ''}" maxlength="200" placeholder="Project code names must not be sent to external models."></label>
    <label class="check"><input type="checkbox" name="default_on" ${r.id ? (r.default_on ? 'checked' : '') : 'checked'}> Always on for every key (untick to make it opt-in per key or team)</label>
    <label class="check"><input type="checkbox" name="enabled" ${r.id ? (r.enabled ? 'checked' : '') : 'checked'}> Enabled</label>
    <p class="xs muted">In streamed replies, a blocking rule ends the stream where the match is detected; text already sent stays with the caller.</p>`, { wide: true, onSubmit: async (d) => { await api('/api/guardrails', { body: { ...d, id: r.id } }); toast('Rule saved & audited'); route(); } });
  const add = $('#add'); if (add) add.onclick = () => form();
  for (const b of $$('[data-ed]', el)) b.onclick = () => form(g.rules.find((r) => r.id === b.dataset.ed));
  for (const b of $$('[data-del]', el)) b.onclick = guard(async () => { if (confirm('Delete this rule? Keys and teams that opted in lose it too.')) { await api(`/api/guardrails/${b.dataset.del}`, { method: 'DELETE' }); route(); } });
};
GW.playground = async (el) => {
  const rs = await api('/api/routes'); const aliases = [...new Set(rs.map((r) => r.alias))];
  el.innerHTML = h`<div class="grid g2"><form class="card form" id="pg"><label class="f">Model<select name="model">${raw(aliases.map((a) => h`<option>${a}</option>`).join(''))}</select></label><label class="f">Guardrails<select name="profile"><option>strict</option><option>balanced</option><option>observe</option></select></label>
    <label class="f">Message<textarea name="msg">Draft a reply to jane.doe@example.com confirming her refund to card 4111 1111 1111 1111.</textarea></label><button class="btn primary" ${aliases.length ? '' : 'disabled'}>Send through GuardianAngel</button></form>
    <div class="card"><div class="card-head"><h3>Response</h3></div><div id="pout" class="small muted">The provider sees ⟦EMAIL_1⟧ and ⟦CARD_1⟧ — your user sees the real values.</div></div></div>`;
  $('#pg').onsubmit = guard(async (e) => { e.preventDefault(); const d = Object.fromEntries(new FormData(e.target)); $('#pout').textContent = 'Thinking…';
    try { const r = await api('/api/playground', { body: { model: d.model, profile: d.profile, messages: [{ role: 'user', content: d.msg }] } }); $('#pout').innerHTML = h`<p>${r.choices[0].message.content}</p><p class="xs muted">${r.guardianangel.provider} · ${r.guardianangel.deployment} · ${r.guardianangel.redactions} items kept private · ${fmt.money(r.guardianangel.cost_usd)}</p>`; }
    catch (err) { $('#pout').innerHTML = h`<div class="banner danger">${err.message}</div>`; } });
};
GW.spend = async (el) => {
  const s = await api('/api/spend?days=30');
  el.innerHTML = h`<div class="grid g2"><div class="card"><div class="card-head"><h3>By model · 30 days</h3></div><div class="table-wrap"><table><thead><tr><th>Alias</th><th>Provider</th><th class="num">Calls</th><th class="num">Tokens</th><th class="num">Cost</th><th class="num">p̄ latency</th></tr></thead><tbody>${raw(s.byModel.map((r) => h`<tr><td class="mono">${r.alias}</td><td>${r.provider}</td><td class="num">${r.n}</td><td class="num">${fmt.num((r.inp || 0) + (r.outp || 0))}</td><td class="num">${fmt.money(r.cost)}</td><td class="num">${Math.round(r.lat || 0)} ms</td></tr>`).join(''))}</tbody></table></div></div>
    <div class="card"><div class="card-head"><h3>By key</h3></div><div class="table-wrap"><table><thead><tr><th>Key</th><th class="num">Calls</th><th class="num">Cost</th></tr></thead><tbody>${raw(s.byKey.map((r) => h`<tr><td>${r.name}</td><td class="num">${r.n}</td><td class="num">${fmt.money(r.cost)}</td></tr>`).join(''))}</tbody></table></div></div>
    <div class="card"><div class="card-head"><h3>By user</h3></div><div class="table-wrap"><table><thead><tr><th>User</th><th class="num">Calls</th><th class="num">Cost</th></tr></thead><tbody>${raw(s.byUser.map((r) => h`<tr><td>${r.name}</td><td class="num">${r.n}</td><td class="num">${fmt.money(r.cost)}</td></tr>`).join('') || '<tr><td colspan="3" class="muted small">No attributed spend yet</td></tr>')}</tbody></table></div></div>
    <div class="card"><div class="card-head"><h3>By team</h3></div><div class="table-wrap"><table><thead><tr><th>Team</th><th class="num">Calls</th><th class="num">Cost</th></tr></thead><tbody>${raw(s.byTeam.map((r) => h`<tr><td>${r.name}</td><td class="num">${r.n}</td><td class="num">${fmt.money(r.cost)}</td></tr>`).join('') || '<tr><td colspan="3" class="muted small">No team spend yet</td></tr>')}</tbody></table></div></div></div><br>
    <div class="card"><div class="card-head"><h3>Latest requests</h3></div><div class="table-wrap"><table><thead><tr><th>When</th><th>User</th><th>Alias</th><th>Provider</th><th class="num">In/Out</th><th class="num">Cost</th><th>Status</th><th>Privacy & guardrails</th></tr></thead><tbody>${raw(s.recent.map((r) => h`<tr><td class="small">${fmt.ago(r.ts)}</td><td class="small">${r.user_email || '—'}</td><td class="mono small">${r.alias}</td><td class="small">${r.provider}</td><td class="num small">${r.in_tok}/${r.out_tok}</td><td class="num small">${fmt.money(r.cost)}</td><td>${raw(r.status === 200 ? '<span class="chip ok">200</span>' : h`<span class="chip sev sev-high">${r.status} ${r.blocked || ''}</span>`)}${raw(r.cache ? ' <span class="chip">cache</span>' : '')}</td><td class="small">${r.redactions ? r.redactions + ' kept private ' : ''}${raw(list(r.guardrails).map((g) => h`<span class="chip">${g}</span>`).join(' '))}</td></tr>`).join(''))}</tbody></table></div></div>`;
};

// ---- Access: users & teams ----
const ROLE_OPTS = [['developer', 'Developer — run jobs and agents, own keys'], ['security', 'Security — manage gateway, teams, guardrails, MCP, agents, repos; approve'], ['auditor', 'Auditor — read-only incl. audit log'], ['admin', 'Admin — everything (MFA required)']];
const ACCESS = {}; // Access page tabs (users, teams, requests, sign-in) — declared before any tab registers itself
VIEWS.access = async (m, tab) => {
  const isAdmin = ME.role === 'admin';
  tab = tab || (isAdmin ? 'users' : 'teams');
  const tabs = isAdmin ? ['users', 'teams', 'requests', 'sign-in'] : ['teams', 'requests'];
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">Access</div><h1>People, teams and budgets</h1><p>Budgets stack: a request must fit the key's budget, its owner's budget and the team's budget. Model allow-lists stack the same way. Spend limits can reset daily, weekly or monthly (UTC).</p></div></div>
    <div class="tabs" role="tablist">${raw(tabs.map((t) => { const n = t === 'requests' ? ME.pending?.budgetRequests : t === 'users' ? ME.pending?.registrations : 0; return `<button role="tab" aria-selected="${t === tab}" data-t="${t}">${t[0].toUpperCase() + t.slice(1).replace('-', ' ')}${n ? ` <span class="badge">${n}</span>` : ''}</button>`; }).join(''))}</div><div id="tab"></div>`;
  for (const b of $$('[data-t]', m)) b.onclick = () => { location.hash = `#/access/${b.dataset.t}`; };
  await ACCESS[tabs.includes(tab) ? tab : tabs[0]]($('#tab'));
  applyDims(m);
};
ACCESS.requests = async (el) => {
  const rs = await api('/api/budget-requests');
  el.innerHTML = h`<p class="small muted">People ask for more budget from <b>My usage</b>. Approving sets the new budget immediately; the requester is emailed either way (when email is set up). Nobody can decide their own request.</p>
    ${raw(rs.length ? `<div class="table-wrap"><table><thead><tr><th>Requested by</th><th>Budget</th><th class="num">Current → asked</th><th>Reason</th><th>Status</th><th></th></tr></thead><tbody>${rs.map((r) => h`<tr><td><b>${r.user_email}</b><div class="xs muted">${fmt.ago(r.created)}</div></td><td class="small">${r.scope} · ${r.target_name}${r.period ? ' · ' + r.period : ''}</td><td class="num">${fmt.money(r.current)} → <b>${fmt.money(r.requested)}</b></td><td class="small">${r.reason}</td>
      <td><span class="chip ${REQ_CHIP[r.status]}">${r.status}</span>${raw(r.decided_by ? h`<div class="xs muted">${r.decided_by}${r.status === 'approved' ? ' · ' + fmt.money(r.approved_amount) : ''}${r.note ? ': ' + r.note : ''}</div>` : '')}</td>
      <td class="num">${raw(r.status !== 'pending' ? '' : r.user_email === ME.email ? '<span class="xs muted">yours — another approver decides</span>' : h`<div class="row end"><button class="btn sm primary" data-ok="${r.id}">Approve</button><button class="btn sm danger" data-no="${r.id}">Deny</button></div>`)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="card empty"><h3>No budget requests</h3><p>When someone asks for more budget, it appears here.</p></div>')}`;
  const find = (rid) => rs.find((x) => x.id === rid);
  for (const b of $$('[data-ok]', el)) b.onclick = () => { const r = find(b.dataset.ok);
    modal(`Approve ${r.user_email}`, h`<p class="small">Raise <b>${r.scope} · ${r.target_name}</b> from ${fmt.money(r.current)}${r.period ? ' ' + r.period : ''}.</p><p class="small muted">“${r.reason}”</p>
      <label class="f">Approved budget, USD (you can approve less)<input name="amount" type="number" min="0.01" step="0.01" value="${r.requested}" required></label><label class="f">Note to the requester (optional)<input name="note" maxlength="500"></label>`,
    { submit: 'Approve', onSubmit: async (d) => { await api(`/api/budget-requests/${r.id}/decide`, { body: { decision: 'approve', amount: +d.amount, note: d.note } }); toast('Approved — budget updated'); await refreshMe(); route(); } }); };
  for (const b of $$('[data-no]', el)) b.onclick = () => { const r = find(b.dataset.no);
    modal(`Deny ${r.user_email}`, h`<label class="f">Reason for the requester<input name="note" required maxlength="500" placeholder="e.g. Use the cheaper “fast” model for this workload"></label>`,
    { submit: 'Deny', onSubmit: async (d) => { await api(`/api/budget-requests/${r.id}/decide`, { body: { decision: 'deny', note: d.note } }); toast('Request denied'); await refreshMe(); route(); } }); };
};
ACCESS['sign-in'] = async (el) => {
  const [sso, reg, smtp, teams] = await Promise.all([api('/api/sso'), api('/api/registration'), api('/api/smtp'), api('/api/teams')]);
  el.innerHTML = h`<div class="card mb"><div class="card-head"><h3>Single sign-on</h3><div class="row"><button class="btn sm" id="add-entra">${raw(MS_LOGO)} Add Microsoft Entra ID</button><button class="btn sm" id="add-oidc">Add OpenID Connect provider</button></div></div>
      <p class="small">Redirect URI to register with your identity provider: <code class="mono">${sso.redirectUri}</code> <button class="btn ghost sm" id="copy-ru">Copy</button></p>
      ${raw(sso.redirectUri.startsWith('http://') && !/localhost|127\.0\.0\.1/.test(sso.redirectUri) ? '<div class="banner danger">GA_PUBLIC_URL is plain http. Identity providers require https outside localhost — put TLS in front and set GA_PUBLIC_URL.</div>' : '')}
      ${raw(sso.providers.length ? `<div class="table-wrap"><table><thead><tr><th>Button</th><th>Provider</th><th>Domains</th><th>New users</th><th>MFA</th><th class="num">Users</th><th></th></tr></thead><tbody>${sso.providers.map((p) => h`<tr${raw(p.enabled ? '' : ' class="muted"')}><td><b>Sign in with ${p.name}</b>${raw(p.enabled ? '' : ' <span class="chip">off</span>')}</td><td class="small">${p.kind === 'entra' ? 'Entra ID · ' + p.tenant : p.issuer}<div class="xs muted mono">${p.client_id}</div></td>
        <td class="small">${p.allowed_domains.join(', ') || 'any'}</td><td class="small">${p.auto_provision ? 'created as ' + p.default_role : 'must exist'}${Object.keys(p.role_map).length ? ` · ${Object.keys(p.role_map).length} group mapping(s)` : ''}</td><td class="small">${p.trust_mfa ? 'trusted from IdP' : 'local TOTP too'}</td><td class="num">${p.users}</td>
        <td class="num"><div class="row end"><button class="btn sm" data-test="${p.id}">Test</button><button class="btn sm" data-ed="${p.id}">Edit</button><button class="btn sm danger" data-del="${p.id}">Delete</button></div></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">No SSO providers yet. Users sign in with email and password.</p>')}</div>
    <div class="grid g2">
    <form class="card form" id="reg"><div class="card-head"><h3>Self-registration & new-user defaults</h3><button class="btn primary sm">Save</button></div>
      <label class="check"><input type="checkbox" name="enabled" ${reg.enabled ? 'checked' : ''}> Let people create their own account from the sign-in page</label>
      <label class="check"><input type="checkbox" name="verifyEmail" ${reg.verifyEmail ? 'checked' : ''} ${smtp.configured ? '' : 'disabled'}> Confirm the email address with a link${smtp.configured ? '' : ' (set up email first)'}</label>
      <label class="check"><input type="checkbox" name="adminApproval" ${reg.adminApproval ? 'checked' : ''}> An admin approves each new account</label>
      <label class="f">Allowed email domains (blank = any)<input name="allowedDomains" value="${reg.allowedDomains.join(', ')}" placeholder="acme.com, acme.ca"></label>
      <div class="eyebrow mt">Every new account (registration and SSO) starts with</div>
      <div class="grid g2"><label class="f">Role<select name="defaultRole">${raw(['developer', 'auditor'].map((r) => h`<option ${r === reg.defaultRole ? 'selected' : ''}>${r}</option>`).join(''))}</select></label><label class="f">Team<select name="defaultTeamId"><option value="">No team</option>${raw(teams.map((t) => h`<option value="${t.id}" ${t.id === reg.defaultTeamId ? 'selected' : ''}>${t.name}</option>`).join(''))}</select></label></div>
      <div class="grid g2"><label class="f">Budget USD (0 = none)<input name="defaultBudget" type="number" min="0" step="0.01" value="${reg.defaultBudget}"></label><label class="f">Budget period${raw(periodSelect(reg.defaultBudgetPeriod).replace('name="budget_period"', 'name="defaultBudgetPeriod"'))}</label></div></form>
    <form class="card form" id="smtp"><div class="card-head"><h3>Email (SMTP)</h3><div class="row"><button class="btn sm" type="button" id="smtp-test" ${smtp.configured ? '' : 'disabled'}>Send test</button><button class="btn primary sm">Save</button></div></div>
      <p class="xs muted">Used for verification links, password resets and budget-request notices. Your own mail server or relay (Microsoft 365, SendGrid, SES…); the password is sealed at rest.</p>
      <div class="grid g3"><label class="f">Host<input name="host" value="${smtp.host || ''}" placeholder="smtp.office365.com" required></label><label class="f">Port<input name="port" type="number" value="${smtp.port || 587}" required></label><label class="f">Security<select name="mode">${raw([['starttls', 'STARTTLS (587)'], ['tls', 'TLS (465)'], ['none', 'None — internal relay only']].map(([v, l]) => h`<option value="${v}" ${v === (smtp.mode || 'starttls') ? 'selected' : ''}>${l}</option>`).join(''))}</select></label></div>
      <div class="grid g2"><label class="f">Username<input name="user" value="${smtp.user || ''}" autocomplete="off"></label><label class="f">Password ${smtp.has_password ? '(leave blank to keep)' : ''}<input name="pass" type="password" autocomplete="off"></label></div>
      <label class="f">From<input name="from" value="${smtp.from || ''}" placeholder="GuardianAngel &lt;noreply@acme.com&gt;" required></label></form></div>`;
  $('#copy-ru').onclick = guard(async () => { await navigator.clipboard.writeText(sso.redirectUri); toast('Copied'); });
  const form = (kind, p = {}) => modal(p.id ? `Edit ${p.name}` : kind === 'entra' ? 'Add Microsoft Entra ID' : 'Add OpenID Connect provider', h`
    ${raw(kind === 'entra' ? h`<p class="xs muted">In the Entra admin center: App registrations → New registration → Web redirect URI <span class="mono">${sso.redirectUri}</span>. Then Certificates & secrets → New client secret. For group-based roles, add the <i>groups</i> claim under Token configuration.</p>` : '<p class="xs muted">Works with Google Workspace, Okta, Auth0, Keycloak, Ping, JumpCloud and any provider that publishes /.well-known/openid-configuration.</p>')}
    <label class="f">Button label<input name="name" required value="${p.name || (kind === 'entra' ? 'Microsoft' : '')}" placeholder="${kind === 'entra' ? 'Microsoft' : 'Okta'}"></label>
    ${raw(kind === 'entra' ? h`<label class="f">Directory (tenant) ID<input name="tenant" required value="${p.tenant || ''}" placeholder="00000000-0000-0000-0000-000000000000 or contoso.com"></label>` : h`<label class="f">Issuer URL<input name="issuer" required value="${p.issuer || ''}" placeholder="https://acme.okta.com"></label>`)}
    <div class="grid g2"><label class="f">Client (application) ID<input name="client_id" required value="${p.client_id || ''}"></label><label class="f">Client secret ${p.id ? '(leave blank to keep)' : ''}<input name="client_secret" type="password" autocomplete="off" ${p.id ? '' : 'required'}></label></div>
    <label class="f">Allowed email domains (blank = any${kind === 'entra' ? ' in this tenant' : ''})<input name="allowed_domains" value="${(p.allowed_domains || []).join(', ')}" placeholder="acme.com"></label>
    <label class="check"><input type="checkbox" name="auto_provision" ${p.id ? (p.auto_provision ? 'checked' : '') : 'checked'}> Create an account the first time someone signs in (uses the new-user defaults)</label>
    <label class="f">New accounts start as<select name="default_role">${raw(['developer', 'auditor'].map((r) => h`<option ${r === (p.default_role || 'developer') ? 'selected' : ''}>${r}</option>`).join(''))}</select></label>
    <label class="f">Group → role mapping, one per line (applied at every sign-in; the highest role wins)<textarea name="role_map" placeholder="${kind === 'entra' ? 'a1b2c3d4-…-group-object-id=admin\nGuardianAngel.Security=security' : 'ga-admins=admin\nga-security=security'}">${Object.entries(p.role_map || {}).map(([g, r]) => `${g}=${r}`).join('\n')}</textarea></label>
    <label class="check"><input type="checkbox" name="trust_mfa" ${p.id ? (p.trust_mfa ? 'checked' : '') : 'checked'}> Trust the provider's MFA (enforce MFA there, e.g. with Entra Conditional Access). Untick to also ask for GuardianAngel's own code.</label>
    <label class="check"><input type="checkbox" name="enabled" ${p.id ? (p.enabled ? 'checked' : '') : 'checked'}> Show this button on the sign-in page</label>`,
  { wide: true, onSubmit: async (d) => { await api('/api/sso', { body: { ...d, kind, id: p.id } }); toast('Sign-in option saved & audited'); route(); } });
  $('#add-entra').onclick = () => form('entra');
  $('#add-oidc').onclick = () => form('oidc');
  for (const b of $$('[data-ed]', el)) b.onclick = () => { const p = sso.providers.find((x) => x.id === b.dataset.ed); form(p.kind, p); };
  for (const b of $$('[data-test]', el)) b.onclick = guard(async () => { const r = await api(`/api/sso/${b.dataset.test}/test`, { body: {} }); toast(`Reached ${new URL(r.authorization_endpoint).host} — discovery OK`); });
  for (const b of $$('[data-del]', el)) b.onclick = guard(async () => { if (confirm('Delete this sign-in option? People who only use it will need a password set by an admin.')) { await api(`/api/sso/${b.dataset.del}`, { method: 'DELETE' }); route(); } });
  const boxes = (f) => { const d = Object.fromEntries(new FormData(f)); for (const c of $$('input[type=checkbox]', f)) d[c.name] = c.checked; return d; };
  $('#reg').onsubmit = guard(async (e) => { e.preventDefault(); await api('/api/registration', { method: 'PUT', body: boxes(e.target) }); toast('Registration settings saved & audited'); route(); });
  $('#smtp').onsubmit = guard(async (e) => { e.preventDefault(); const d = boxes(e.target); if (!d.pass) delete d.pass; await api('/api/smtp', { method: 'PUT', body: { ...d, port: +d.port } }); toast('Email settings saved'); route(); });
  $('#smtp-test').onclick = guard(async () => { await api('/api/smtp/test', { body: {} }); toast(`Test email sent to ${ME.email}`); });
};
async function refreshMe() {
  try { ME = await api('/api/me'); CSRF = ME.csrf; } catch { return; }
  const a = $('.nav a[data-page="access"]'); if (!a) return;
  const n = (ME.pending?.budgetRequests || 0) + (ME.pending?.registrations || 0);
  $('.badge', a)?.remove();
  if (n) { const b = document.createElement('span'); b.className = 'badge'; b.textContent = String(n); b.setAttribute('aria-label', `${n} waiting for approval`); a.append(b); }
}
ACCESS.users = async (el) => {
  const [users, teams] = await Promise.all([api('/api/users'), api('/api/teams')]);
  const waiting = users.filter((u) => u.status !== 'active');
  const active = users.filter((u) => u.status === 'active');
  el.innerHTML = h`${raw(waiting.length ? h`<div class="card mb"><div class="card-head"><h3>Waiting for approval or email confirmation</h3></div><div class="table-wrap"><table><thead><tr><th>Email</th><th>Status</th><th>Registered</th><th></th></tr></thead><tbody>${raw(waiting.map((u) => h`<tr><td><b>${u.email}</b>${u.name ? raw(h`<div class="xs muted">${u.name}</div>`) : ''}</td><td>${raw(u.status === 'pending' ? '<span class="chip watch">awaiting approval</span>' : '<span class="chip">email not confirmed</span>')}</td><td class="small">${fmt.ago(u.created)}</td><td class="num"><div class="row end"><button class="btn sm primary" data-approve="${u.id}">Approve</button><button class="btn sm danger" data-reject="${u.id}">Reject</button></div></td></tr>`).join(''))}</tbody></table></div></div>` : '')}
    <div class="row end mb"><button class="btn primary" id="nu">Add user</button></div>
    <div class="table-wrap"><table><thead><tr><th>User</th><th>Role</th><th>Team</th><th>Budget</th><th>Sign-in</th><th class="num">Keys</th><th></th></tr></thead><tbody>${raw(active.map((u) => h`<tr${raw(u.disabled ? ' class="muted"' : '')}>
      <td><b>${u.email}</b>${raw(u.email === ME.email ? ' <span class="chip">you</span>' : '')}${raw(u.disabled ? ' <span class="chip sev sev-high flag">disabled</span>' : '')}${raw(u.locked ? ' <span class="chip sev sev-medium flag">locked</span>' : '')}<div class="xs muted">${u.name ? u.name + ' · ' : ''}since ${fmt.ago(u.created)}${list(u.models).length ? ' · models: ' + list(u.models).join(', ') : ''}</div></td>
      <td><span class="chip watch">${u.role}</span></td><td class="small">${u.team || '—'}</td><td class="budget-cell">${raw(meter(u.spent, u.budget, u.budget_period))}</td>
      <td class="small">${raw([u.sso ? h`<span class="chip">SSO · ${u.sso}</span>` : '', u.has_password ? '<span class="chip">password</span>' : '', u.totp_on ? '<span class="chip ok">TOTP</span>' : ''].filter(Boolean).join(' '))}</td><td class="num">${u.keys}</td>
      <td class="num"><div class="row end"><button class="btn sm" data-ed="${u.id}">Edit</button><button class="btn sm" data-pw="${u.id}">Reset password</button>${raw(u.totp_on ? h`<button class="btn sm" data-mfa="${u.id}">Reset MFA</button>` : '')}${raw(u.locked ? h`<button class="btn sm" data-un="${u.id}">Unlock</button>` : '')}${raw(u.email !== ME.email ? h`<button class="btn sm danger" data-del="${u.id}">Delete</button>` : '')}</div></td></tr>`).join(''))}</tbody></table></div>
    <p class="xs muted mt">Disabling a user signs them out and stops every key they own until they are re-enabled. Deleting a user revokes their keys permanently.</p>`;
  const fields = (u = {}) => h`<label class="f">Role<select name="role" ${u.email === ME.email ? 'disabled' : ''}>${raw(ROLE_OPTS.map(([v, l]) => h`<option value="${v}" ${v === (u.role || 'developer') ? 'selected' : ''}>${l}</option>`).join(''))}</select></label>
    <label class="f">Team${raw(teamSelect(teams, u.team_id || ''))}</label>
    <div class="grid g2"><label class="f">Personal budget USD (0 = none)<input name="budget" type="number" min="0" step="0.01" value="${u.budget ?? 0}"></label><label class="f">Budget period${raw(periodSelect(u.budget_period))}</label></div>
    <label class="f">Allowed model aliases (blank = all)<input name="models" value="${list(u.models).join(', ')}" placeholder="fast, smart"></label>`;
  $('#nu').onclick = () => modal('Add user', h`<label class="f">Email<input name="email" type="email" required></label><label class="f">Temporary password (12+ characters)<input name="password" type="password" minlength="12" required autocomplete="new-password"></label>${raw(fields())}`,
    { submit: 'Add user', onSubmit: async (d) => { await api('/api/users', { body: d }); toast('User added — share the password securely; they can change it under "Password"'); route(); } });
  for (const b of $$('[data-ed]', el)) b.onclick = () => { const u = users.find((x) => x.id === b.dataset.ed);
    modal(`Edit ${u.email}`, h`${raw(fields(u))}${raw(u.email === ME.email ? '<p class="xs muted">You cannot change your own role or disable yourself.</p>' : h`<label class="check"><input type="checkbox" name="disabled" ${u.disabled ? 'checked' : ''}> Disabled — sign-in blocked and all of this user's keys stop working</label>`)}`,
      { onSubmit: async (d) => { if (u.email === ME.email) { delete d.role; delete d.disabled; } await api(`/api/users/${u.id}`, { method: 'PUT', body: d }); toast('User updated & audited'); route(); } }); };
  for (const b of $$('[data-pw]', el)) b.onclick = () => { const u = users.find((x) => x.id === b.dataset.pw);
    modal(`Reset password for ${u.email}`, h`<label class="f">New temporary password<input name="password" type="password" minlength="12" required autocomplete="new-password"></label><p class="xs muted">Signs the user out everywhere and clears any lockout.</p>`, { submit: 'Reset password', onSubmit: async (d) => { await api(`/api/users/${u.id}/password`, { body: d }); toast('Password reset — share it securely'); route(); } }); };
  for (const b of $$('[data-mfa]', el)) b.onclick = guard(async () => { const u = users.find((x) => x.id === b.dataset.mfa); if (confirm(`Reset MFA for ${u.email}? They will scan a new QR code at next sign-in.`)) { await api(`/api/users/${u.id}/reset-mfa`, { body: {} }); toast('MFA reset'); route(); } });
  for (const b of $$('[data-un]', el)) b.onclick = guard(async () => { await api(`/api/users/${b.dataset.un}/unlock`, { body: {} }); toast('Account unlocked'); route(); });
  for (const b of $$('[data-approve]', el)) b.onclick = guard(async () => { await api(`/api/users/${b.dataset.approve}/approve`, { body: {} }); toast('Account approved'); await refreshMe(); route(); });
  for (const b of $$('[data-reject]', el)) b.onclick = guard(async () => { const u = users.find((x) => x.id === b.dataset.reject); if (confirm(`Reject and remove the registration for ${u.email}?`)) { await api(`/api/users/${u.id}/reject`, { body: {} }); toast('Registration rejected'); await refreshMe(); route(); } });
  for (const b of $$('[data-del]', el)) b.onclick = guard(async () => { const u = users.find((x) => x.id === b.dataset.del); if (confirm(`Delete ${u.email}? Their ${u.keys} active key(s) will be revoked. This cannot be undone.`)) { const r = await api(`/api/users/${u.id}`, { method: 'DELETE' }); toast(`User deleted · ${r.keysRevoked} key(s) revoked`); route(); } });
};
ACCESS.teams = async (el) => {
  const [teams, gr] = await Promise.all([api('/api/teams'), api('/api/guardrails')]);
  el.innerHTML = h`<div class="row end mb"><button class="btn primary" id="nt">Create team</button></div>
    ${raw(teams.length ? `<div class="table-wrap"><table><thead><tr><th>Team</th><th>Budget</th><th>Models</th><th>Extra guardrails</th><th class="num">Members</th><th class="num">Keys</th><th></th></tr></thead><tbody>${teams.map((t) => h`<tr><td><b>${t.name}</b><div class="xs muted">${t.description}</div></td><td class="budget-cell">${raw(meter(t.spent, t.budget, t.budget_period))}</td><td class="small">${t.models.join(', ') || 'all'}</td><td>${raw(t.guardrails.map((g) => h`<span class="chip">${g}</span>`).join(' ') || '<span class="xs muted">—</span>')}</td><td class="num">${t.members}</td><td class="num">${t.keys}</td>
      <td class="num"><div class="row end"><button class="btn sm" data-ed="${t.id}">Edit</button><button class="btn sm danger" data-del="${t.id}">Delete</button></div></td></tr>`).join('')}</tbody></table></div>` : '<div class="card empty"><h3>No teams yet</h3><p>Group people and keys to give them a shared budget, a model allow-list and extra guardrails.</p></div>')}
    <p class="xs muted mt">Put people in a team from <b>Access → Users</b>, or assign a key to a team when you create or edit it. A key without a team uses its owner's team.</p>`;
  const form = (t = {}) => modal(t.id ? `Edit ${t.name}` : 'Create team', h`<label class="f">Name<input name="name" required value="${t.name || ''}" placeholder="support"></label><label class="f">Description<input name="description" value="${t.description || ''}" maxlength="200"></label>
    <div class="grid g2"><label class="f">Team budget USD (0 = none)<input name="budget" type="number" min="0" step="0.01" value="${t.budget ?? 0}"></label><label class="f">Budget period${raw(periodSelect(t.budget_period))}</label></div>
    <label class="f">Allowed model aliases (blank = all)<input name="models" value="${(t.models || []).join(', ')}"></label>${raw(ruleChecks(gr.rules, t.guardrails || []))}`,
    { onSubmit: async (d) => { await api('/api/teams', { body: { ...d, id: t.id, guardrails: chosenRules(d) } }); toast('Team saved & audited'); route(); } });
  $('#nt').onclick = () => form();
  for (const b of $$('[data-ed]', el)) b.onclick = () => form(teams.find((t) => t.id === b.dataset.ed));
  for (const b of $$('[data-del]', el)) b.onclick = guard(async () => { if (confirm('Delete this team? Members and keys stay, without a team.')) { await api(`/api/teams/${b.dataset.del}`, { method: 'DELETE' }); route(); } });
};

// ---- MCP ----
VIEWS.mcp = async (m) => {
  const servers = await api('/api/mcp');
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">MCP control plane</div><h1>Approved tools only</h1><p>Register remote MCP servers once. Every tool is pinned by hash; a changed description or schema is quarantined until someone re-approves it. Clients and agents reach approved tools through one endpoint: <span class="mono">${location.origin}/mcp</span>.</p></div><button class="btn primary" id="add">Register server</button></div>
    <div class="banner">GuardianAngel never launches local (stdio) MCP processes from the web — run them in their own container behind an HTTP bridge. This closes the class of attack behind 2026's KEV-listed gateway exploits.</div>
    ${raw(servers.length ? servers.map((s) => h`<div class="card mb"><div class="card-head"><div><h3>${s.name}</h3><div class="xs muted mono">${s.url}</div></div><div class="row"><span class="chip ${s.status === 'online' ? 'ok' : ''}">${s.status.slice(0, 50)}</span><button class="btn sm" data-sync="${s.id}">Re-sync</button><button class="btn sm danger" data-del="${s.id}">Remove</button></div></div>
      ${raw(s.tools.length ? `<div class="table-wrap"><table><thead><tr><th>Tool</th><th>Description</th><th>Checks</th><th>Status</th><th></th></tr></thead><tbody>${s.tools.map((t) => h`<tr><td class="mono small"><b>${s.name}__${t.name}</b></td><td class="small">${String(t.description || '').slice(0, 160)}</td><td>${raw(t.flags.length ? t.flags.map((f) => h`<span class="chip sev sev-high flag">${f}</span>`).join(' ') : '<span class="chip ok">clean</span>')}</td><td>${raw(t.status === 'approved' ? '<span class="chip ok">approved</span>' : t.status === 'quarantined' ? '<span class="chip sev sev-critical">quarantined</span>' : h`<span class="chip">${t.status}</span>`)}</td>
        <td class="num"><div class="row end">${t.status !== 'approved' ? raw(h`<button class="btn sm primary" data-ap="${s.id}|${t.name}">Approve</button>`) : ''}${t.status !== 'blocked' ? raw(h`<button class="btn sm" data-bl="${s.id}|${t.name}">Block</button>`) : ''}</div></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">No tools discovered.</p>')}</div>`).join('') : '<div class="card empty"><h3>No MCP servers</h3><p>Register GitHub, GitLab, Jira, Confluence, databases or internal MCP servers.</p></div>')}`;
  $('#add').onclick = () => modal('Register MCP server', h`<label class="f">Name<input name="name" required placeholder="github"></label><label class="f">Streamable HTTP URL<input name="url" required placeholder="https://mcp.example.com/mcp"></label><label class="f">Bearer token (optional)<input name="token" type="password" autocomplete="off"></label>`, { submit: 'Register & discover', onSubmit: async (d) => { const r = await api('/api/mcp', { body: d }); toast(r.sync?.error ? `Registered, but discovery failed: ${r.sync.error}` : `Discovered ${r.sync.total} tools (${r.sync.quarantined} quarantined)`, !!r.sync?.error); route(); } });
  for (const b of $$('[data-sync]', m)) b.onclick = guard(async () => { const r = await api(`/api/mcp/${b.dataset.sync}/sync`, { body: {} }); toast(`+${r.added} new · ${r.changed} changed · ${r.quarantined} quarantined`); route(); });
  for (const b of $$('[data-del]', m)) b.onclick = guard(async () => { if (confirm('Remove server?')) { await api(`/api/mcp/${b.dataset.del}`, { method: 'DELETE' }); route(); } });
  for (const b of $$('[data-ap],[data-bl]', m)) b.onclick = guard(async () => { const [id, name] = (b.dataset.ap || b.dataset.bl).split('|'); await api(`/api/mcp/${id}/tool`, { body: { name, status: b.dataset.ap ? 'approved' : 'blocked' } }); route(); });
};

// ---- Trust ----
VIEWS.trust = async (m) => {
  const isAdmin = ME.role === 'admin';
  const [pol, au, ver, pqc, sec] = await Promise.all([api('/api/policy'), api('/api/audit?limit=150'), api('/api/audit/verify'), api('/api/pqc'), api('/api/security')]);
  const p = pol.policy;
  m.innerHTML = h`<div class="page-head"><div><div class="eyebrow">Trust</div><h1>Policy, cryptography and audit</h1><p>Every setting is versioned in the audit log. The log is a SHA-256 hash chain where each entry is signed with ML-DSA-65; anyone with the public key can verify it.</p></div></div>
    <div class="grid g2"><form class="card form" id="pol"><div class="card-head"><h3>Policy</h3>${ME.role === 'admin' ? raw('<button class="btn primary sm">Save</button>') : ''}</div>
      <label class="f">Default agent model alias<input name="defaultAgentModel" value="${pol.defaultAgentModel}" placeholder="e.g. smart"></label>
      <label class="f">Routing<select name="routing"><option value="ordered" ${p.routing !== 'cost' ? 'selected' : ''}>Ordered with fallback</option><option value="cost" ${p.routing === 'cost' ? 'selected' : ''}>Cheapest first</option></select></label>
      <label class="check"><input type="checkbox" name="piiOnlyZeroRetention" ${p.piiOnlyZeroRetention ? 'checked' : ''}> Requests containing PII may only go to zero-retention or local models</label>
      <label class="f">Allowed data regions (blank = any). "canada" = every Canadian cloud region. Providers without a matching region are never used.<input name="allowedRegions" value="${(p.allowedRegions || []).join(', ')}" placeholder="canada"></label>
      <div class="grid g2"><label class="f">Parallel remediation jobs<input name="maxParallelJobs" type="number" value="${p.maxParallelJobs}"></label><label class="f">Minimum risk to auto-fix (0–100)<input name="minRiskToFix" type="number" value="${p.minRiskToFix}"></label></div>
      <label class="f">Model request timeout, seconds (10–1800; raise it for large local models that load on first use)<input name="timeoutSec" type="number" min="10" max="1800" value="${p.timeoutSec || 120}"></label>
      <label class="check"><input type="checkbox" name="openPRs" ${p.openPRs !== false ? 'checked' : ''}> Open PRs/MRs automatically (merging is always human)</label>
      <label class="check"><input type="checkbox" name="mcpAutoApproveClean" ${p.mcpAutoApproveClean ? 'checked' : ''}> Auto-approve MCP tools that pass every poisoning check</label>
      <label class="check"><input type="checkbox" name="mcpRequireHttps" ${p.mcpRequireHttps ? 'checked' : ''}> Require HTTPS for MCP servers</label></form>
    <div class="card"><div class="card-head"><h3>Post-quantum cryptography</h3></div><dl class="kv"><dt>Secrets at rest</dt><dd>${pqc.envelope}</dd><dt>Integrity</dt><dd>${pqc.signatures}</dd><dt>Key ID</dt><dd class="mono">${pqc.kid}</dd><dt>ML-DSA-65 public key</dt><dd><div class="row spread"><span class="xs muted">${pqc.mldsa65.length.toLocaleString()} characters · verifies the audit log and signed reports</span><button type="button" class="btn sm" data-copy-key="mldsa">Copy</button></div><pre class="keybox" tabindex="0" aria-label="ML-DSA-65 public key">${pqc.mldsa65}</pre></dd></dl>
      <div class="evidence mt"><div><div class="eyebrow">Audit chain</div><b>${ver.checked}</b> entries</div><div class="arrow">→</div><div class="side-b">${raw(ver.ok ? '<span class="chip ok">intact & signed</span>' : h`<span class="chip sev sev-critical">broken at #${ver.brokenAt}</span>`)}</div></div></div></div><br>
    <form class="card form mb" id="sec"><div class="card-head"><h3>Security policy</h3><div class="row">${raw(isAdmin ? '<a class="btn sm" href="/api/backup">Download backup</a><button class="btn primary sm">Save</button>' : '<span class="xs muted">Admins can change these</span>')}</div></div>
      <fieldset class="plain" ${isAdmin ? '' : 'disabled'}>
      <div class="eyebrow">Accounts & sessions</div>
      <div class="grid g4"><label class="f">Minimum password length<input name="passwordMinLength" type="number" min="12" max="128" value="${sec.passwordMinLength}"></label><label class="f">Session length (hours)<input name="sessionHours" type="number" min="1" max="24" value="${sec.sessionHours}"></label>
        <label class="f">Lock after failed sign-ins<input name="lockoutAttempts" type="number" min="3" max="20" value="${sec.lockoutAttempts}"></label><label class="f">Lock for (minutes)<input name="lockoutMinutes" type="number" min="1" max="1440" value="${sec.lockoutMinutes}"></label></div>
      <label class="check"><input type="checkbox" name="mfaForAll" ${sec.mfaForAll ? 'checked' : ''}> Require MFA for every role (admins always need it). People without MFA are asked to set it up at their next request.</label>
      <div class="eyebrow mt">Virtual keys</div>
      <div class="grid g2"><label class="f">Maximum key lifetime in days (0 = keys may never expire)<input name="maxKeyDays" type="number" min="0" max="3650" value="${sec.maxKeyDays}"></label><label class="f">Highest budget a developer may give their own key, USD (0 = no cap)<input name="devKeyBudgetCap" type="number" min="0" step="0.01" value="${sec.devKeyBudgetCap}"></label></div>
      <div class="eyebrow mt">Gateway access (/v1 and /mcp)</div>
      <div class="grid g2"><label class="f">IP allow-list — IPs or CIDR ranges, comma-separated (blank = any)<input name="gatewayIpAllowlist" value="${sec.gatewayIpAllowlist.join(', ')}" placeholder="10.0.0.0/8, 192.168.1.20"></label><label class="f">Maximum prompt size, characters (0 = no limit)<input name="maxPromptChars" type="number" min="0" value="${sec.maxPromptChars}"></label></div>
      <div class="eyebrow mt">Personal information (PIPEDA · Quebec Law 25)</div>
      <label class="check"><input type="checkbox" name="piiAlwaysProtect" ${sec.piiAlwaysProtect ? 'checked' : ''}> Always pseudonymise personal information before it leaves — for every key, including keys on the "observe" profile</label>
      <div class="grid g2"><label class="f">Keep usage records, agent runs and job logs for (days; 0 = keep forever)<input name="retentionDays" type="number" min="0" max="3650" value="${sec.retentionDays}"></label><div class="xs muted">Older records are deleted automatically every 6 hours. The signed audit log is kept: it is the accountability record and cannot be altered.</div></div>
      <p class="xs muted">Behind Docker or a reverse proxy, the gateway sees the proxy's address unless GA_TRUST_PROXY=1 is set. Test the allow-list from a client before relying on it. Backups contain the sealed keys and a consistent database copy, and only open with the same GA_MASTER_SECRET.</p>
      </fieldset></form>
    ${raw(isAdmin ? '<div class="card mb" id="vault"><p class="muted small">Loading key slots…</p></div>' : '')}
    <div class="card"><div class="card-head"><h3>Audit log</h3></div><div class="table-wrap"><table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>${raw(au.map((a) => h`<tr><td class="small">${fmt.ago(a.ts)}</td><td class="small">${a.actor}</td><td class="mono small">${a.action}</td><td class="small mono">${String(a.target).slice(0, 40)}</td><td class="xs mono muted">${String(a.detail).slice(0, 120)}</td></tr>`).join(''))}</tbody></table></div></div>`;
  if ($('#vault')) renderVault($('#vault'));
  $('#sec').onsubmit = guard(async (e) => { e.preventDefault(); const f = e.target; const d = Object.fromEntries(new FormData(f)); for (const c of $$('input[type=checkbox]', f)) d[c.name] = c.checked;
    await api('/api/security', { method: 'PUT', body: d }); toast('Security policy saved & audited'); route(); });
  for (const b of $$('[data-copy-key]', m)) b.onclick = guard(async () => { await navigator.clipboard.writeText(pqc.mldsa65); toast('ML-DSA-65 public key copied'); });
  $('#pol').onsubmit = guard(async (e) => { e.preventDefault(); const f = e.target; const d = Object.fromEntries(new FormData(f)); for (const c of $$('input[type=checkbox]', f)) d[c.name] = c.checked;
    await api('/api/policy', { method: 'PUT', body: { defaultAgentModel: d.defaultAgentModel, policy: { routing: d.routing, piiOnlyZeroRetention: d.piiOnlyZeroRetention, allowedRegions: d.allowedRegions.split(',').map((s) => s.trim()).filter(Boolean), maxParallelJobs: +d.maxParallelJobs, minRiskToFix: +d.minRiskToFix, timeoutSec: +d.timeoutSec || 120, openPRs: d.openPRs, mcpAutoApproveClean: d.mcpAutoApproveClean, mcpRequireHttps: d.mcpRequireHttps } } }); toast('Policy saved & audited'); });
};

// ---- Trust → Encryption: key slots ----
const SLOT_INFO = {
  auto: ['Auto-unlock key', 'Random key file in a separate keyring volume. Starts unattended; a copy of the data volume alone cannot be opened.'],
  env: ['Environment secret', 'GA_MASTER_SECRET from your platform secret store (Cloudflare, Kubernetes…).'],
  recovery: ['Recovery kit', 'One-time code you keep offline. Use it to unlock after a disaster or to restore a backup elsewhere.'],
  passphrase: ['Admin passphrase', 'Typed into the unlock screen after a restart. Nothing is stored that can open it.'],
  'azure-kv': ['Azure Key Vault', 'Wrapped by a non-exportable Key Vault key; unlocks with the managed identity.'],
  'aws-kms': ['AWS KMS', 'Wrapped by a KMS key; unlocks with the task role / instance profile.'],
  'gcp-kms': ['Google Cloud KMS', 'Wrapped by a Cloud KMS key; unlocks with the attached service account.'],
};
async function renderVault(el) {
  const v = await api('/api/vault');
  const has = (t) => v.slots.some((s) => s.type === t);
  el.innerHTML = h`<div class="card-head"><h3>Encryption & key slots</h3><span class="xs muted mono">${v.kid}</span></div>
    <p class="small">Your secrets are sealed under one root key. Each slot below is an independent way to unlock it — any one is enough, so add a second before removing one. ${v.unattended ? 'This server can start on its own.' : raw('<b>No unattended slot: after every restart an admin must unlock it in the browser.</b>')}</p>
    ${raw(!has('recovery') ? '<div class="banner danger"><b>No recovery kit.</b>&nbsp;If this server or its keyring volume is lost, the stored secrets cannot be recovered. Create one and keep it offline.</div>' : '')}
    ${raw(has('auto') && v.autoBesideData ? '<div class="banner danger">The auto-unlock key sits in the data directory. Set GA_KEYRING_DIR to a separate volume.</div>' : '')}
    <div class="table-wrap"><table><thead><tr><th>Slot</th><th>Details</th><th>Added</th><th>Last used</th><th></th></tr></thead><tbody>${raw(v.slots.map((s) => h`<tr><td><b>${SLOT_INFO[s.type]?.[0] || s.type}</b>${s.label ? raw(h` <span class="chip">${s.label}</span>`) : ''}${raw(v.unlockedBy === s.type ? ' <span class="chip ok">unlocked this run</span>' : '')}<div class="xs muted">${SLOT_INFO[s.type]?.[1] || ''}</div></td><td class="mono xs clip">${s.ref || '—'}</td><td class="small">${fmt.ago(s.created)}</td><td class="small">${s.lastUsed ? fmt.ago(s.lastUsed) : '—'}</td><td class="num"><button class="btn sm danger" data-rm="${s.id}" ${v.slots.length < 2 ? 'disabled' : ''}>Remove</button></td></tr>`).join(''))}</tbody></table></div>
    <div class="row mt"><button class="btn sm primary" data-add="recovery">${has('recovery') ? 'Replace recovery kit' : 'Create recovery kit'}</button><button class="btn sm" data-add="passphrase">Add passphrase</button>${raw(has('auto') ? '' : '<button class="btn sm" data-add="auto">Add auto-unlock key</button>')}<button class="btn sm" data-add="azure-kv">Azure Key Vault</button><button class="btn sm" data-add="aws-kms">AWS KMS</button><button class="btn sm" data-add="gcp-kms">Google Cloud KMS</button>${raw(v.envSecretPresent && !has('env') ? '<button class="btn sm" data-add="env">Bind GA_MASTER_SECRET</button>' : '')}</div>`;
  const done = (msg) => { toast(msg); renderVault(el); };
  const KMS_FORMS = {
    'azure-kv': h`<label class="f">Key identifier<input name="keyId" required placeholder="https://my-vault.vault.azure.net/keys/guardianangel"></label><p class="xs muted">Give the app's managed identity the <b>Key Vault Crypto User</b> role on this key (wrapKey + unwrapKey). Outside Azure, set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET (or workload identity).</p>`,
    'aws-kms': h`<label class="f">KMS key ARN or alias<input name="keyId" required placeholder="arn:aws:kms:us-east-1:123456789012:key/…"></label><p class="xs muted">Allow kms:Encrypt and kms:Decrypt for the task role / instance profile, with the encryption context <span class="mono">app=guardianangel</span>.</p>`,
    'gcp-kms': h`<label class="f">Key name<input name="name" required placeholder="projects/my-proj/locations/global/keyRings/ga/cryptoKeys/root"></label><p class="xs muted">Grant the service account <b>Cloud KMS CryptoKey Encrypter/Decrypter</b> on this key.</p>`,
  };
  for (const b of $$('[data-add]', el)) b.onclick = guard(async () => {
    const t = b.dataset.add;
    if (t === 'recovery') {
      if (has('recovery') && !confirm('Create a new recovery kit? The old recovery code stops working.')) return;
      const r = await api('/api/vault/slots', { body: { type: 'recovery' } });
      const kit = `GuardianAngel recovery kit\n==========================\nKeystore: ${r.kid}\nCreated:  ${new Date().toISOString()}\nServer:   ${location.origin}\n\nRecovery code:\n\n    ${r.recoveryCode}\n\nUse it on the unlock screen if the server starts locked, or to open a backup on a new server.\nKeep this offline (printed, or in a password manager). Anyone with it and a copy of the data can read the stored secrets.\n`;
      modal('Save your recovery kit', h`<p class="small">This code is shown <b>once</b>. GuardianAngel keeps only a scrypt-protected copy that cannot reveal it.</p><pre class="code">${r.recoveryCode}</pre><div class="row"><button class="btn primary" type="button" id="dl">Download kit (.txt)</button></div>`);
      $('#dl').onclick = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([kit], { type: 'text/plain' })); a.download = `guardianangel-recovery-${r.kid}.txt`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
      return renderVault(el);
    }
    if (t === 'auto' || t === 'env') { await api('/api/vault/slots', { body: { type: t } }); return done('Slot added'); }
    if (t === 'passphrase') return modal('Add an unlock passphrase', h`<label class="f">Label (whose passphrase)<input name="label" maxlength="60" placeholder="alex"></label><label class="f">Passphrase (16+ characters — several random words)<input name="passphrase" type="password" minlength="16" required autocomplete="new-password"></label><label class="f">Repeat<input name="again" type="password" minlength="16" required autocomplete="new-password"></label>`,
      { submit: 'Add passphrase', onSubmit: async (d) => { if (d.passphrase !== d.again) throw new Error('The passphrases differ'); await api('/api/vault/slots', { body: { type: 'passphrase', label: d.label, passphrase: d.passphrase } }); done('Passphrase slot added'); } });
    modal(`Add ${SLOT_INFO[t][0]}`, h`${raw(KMS_FORMS[t])}<label class="f">Label (optional)<input name="label" maxlength="60"></label><p class="xs muted">GuardianAngel wraps the root key and immediately unwraps it again to prove access before saving the slot.</p>`,
      { submit: 'Wrap & add', onSubmit: async (d) => { await api('/api/vault/slots', { body: { ...d, type: t } }); done(`${SLOT_INFO[t][0]} slot added`); } });
  });
  for (const b of $$('[data-rm]', el)) b.onclick = guard(async () => { if (confirm('Remove this key slot? Make sure another slot you control still works.')) { await api(`/api/vault/slots/${b.dataset.rm}`, { method: 'DELETE' }); done('Slot removed'); } });
}

// ---------------- live updates ----------------
function live() {
  const es = new EventSource('/api/stream');
  es.addEventListener('job', (ev) => {
    const e = JSON.parse(ev.data);
    if (current?.page === 'job' && current.arg === e.job) { if (e.msg) { const t = $('#tl'); if (t) { t.insertAdjacentHTML('beforeend', tl(e)); t.scrollTop = t.scrollHeight; } } if (e.stage) route(); } // nosemgrep: react-unsanitized-method — tl() builds HTML with the escaping h`` template
    else if (current?.page === 'protect' && e.stage) route();
  });
  es.onerror = () => { es.close(); setTimeout(live, 5000); };
}

function unlockScreen() {
  $('#app').innerHTML = h`<div class="auth-wrap"><div class="auth-theme" data-theme-switch></div><div class="card auth-card"><div class="brand">${raw(MARK)}<div><div class="brand-name">GuardianAngel is locked</div><div class="brand-sub">Keys stay sealed until someone who holds a key slot unlocks them</div></div></div>
    <p class="small">This server restarted and could not unlock its keys on its own (no auto key, cloud KMS or environment secret available). Enter an admin <b>unlock passphrase</b> or the <b>recovery code</b> from the recovery kit.</p>
    <form class="form" id="f"><label class="f">Passphrase or recovery code<input name="secret" type="password" required autocomplete="off"></label><button class="btn primary">Unlock</button></form>
    <p class="xs muted mt">Attempts are rate-limited. Nothing else is served while locked.</p></div></div>`;
  $('#f').onsubmit = guard(async (e) => { e.preventDefault(); await api('/api/vault/unlock', { body: { secret: new FormData(e.target).get('secret') } }); toast('Unlocked'); start(); });
}

async function start() {
  const vs = await api('/api/vault/state').catch(() => ({ locked: false }));
  if (vs.locked) return unlockScreen();
  try { ME = await api('/api/me'); CSRF = ME.csrf; } catch { return authFlow(); }
  if (!ME.mfaOk) return authFlow({ mfa: true }); // signed in (password or SSO) but the TOTP step is still due
  if (ME.mustEnrollMfa) return enrollScreen();
  renderShell(); window.onhashchange = route; route(); live();
}
start();
