// Browser smoke test: drives a headless Chromium browser (Chrome or Edge) over the DevTools protocol
// through every console page and the main dialogs of a FRESH GuardianAngel instance, and fails on any
// uncaught script error. Complements test/e2e.mjs, which tests the server without a browser.
//
// Usage: node test/ui-smoke.mjs <baseUrl> <bootstrapToken> <browserPath> <profileDir>   (UI_THEME=light|dark optional)
//   e.g. docker run -d -p 127.0.0.1:4100:4000 -e GA_PUBLIC_URL=http://localhost:4100 -e GA_ALLOWED_HOSTS=localhost:4100 guardianangel:latest
// Extra browser flags (CI): UI_BROWSER_ARGS="--no-sandbox"
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';

const [BASE, TOKEN, EDGE, PROFILE] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let cookie = '', csrf = '';
async function call(method, p, body) {
  const r = await fetch(BASE + p, { method, headers: { 'content-type': 'application/json', cookie, ...(csrf ? { 'x-csrf-token': csrf } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  if (j?.csrf) csrf = j.csrf;
  if (!r.ok) throw new Error(`${method} ${p} → ${r.status} ${t.slice(0, 200)}`);
  return j;
}
function totp(secret) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of secret) bits += A.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac('sha1', key).update(ctr).digest(); const o = h[19] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, '0');
}

// ---- seed an admin and some data ----
await call('POST', '/api/setup', { token: TOKEN, email: 'admin@example.test', password: 'smoke-test-password-1' });
await call('POST', '/api/login', { email: 'admin@example.test', password: 'smoke-test-password-1' });
const en = await call('POST', '/api/mfa/enroll', {});
await call('POST', '/api/mfa/confirm', { code: totp(en.secret) });
const team = await call('POST', '/api/teams', { name: 'support', budget: 20, budget_period: 'monthly' });
await call('POST', '/api/users', { email: 'dev@example.test', password: 'dev-password-12345', role: 'developer', team_id: team.id, budget: 5, budget_period: 'monthly' });
const prov = await call('POST', '/api/providers', { kind: 'custom', name: 'local', base_url: 'http://127.0.0.1:9/v1', api_key: 'x' });
await call('POST', '/api/routes', { alias: 'smart', provider_id: prov.id, upstream: 'm', in_cost: 1, out_cost: 2 });
await call('POST', '/api/guardrails', { name: 'codenames', kind: 'keywords', pattern: 'falcon', action: 'block', stage: 'input' });
await call('POST', '/api/guardrails', { name: 'optin', kind: 'regex', pattern: 'INC-\\d+', action: 'redact', stage: 'both', default_on: false });
await call('POST', '/api/keys', { name: 'bot', budget: 3, budget_period: 'weekly', guardrails: ['optin'] });
const sid = cookie.split('=')[1];

// ---- drive Edge ----
const extra = (process.env.UI_BROWSER_ARGS || '').split(' ').filter(Boolean);
const edge = spawn(EDGE, ['--headless=new', '--disable-gpu', ...extra, `--user-data-dir=${PROFILE}`, '--remote-debugging-port=9333', 'about:blank'], { stdio: 'ignore' });
let target;
for (let i = 0; i < 100 && !target; i++) { await sleep(200); try { target = (await (await fetch('http://127.0.0.1:9333/json/list')).json()).find((t) => t.type === 'page'); } catch {} }
if (!target) { console.error('Browser did not start: ' + EDGE); edge.kill(); process.exit(2); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0; const pending = new Map(); const errors = [];
ws.addEventListener('message', (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description?.split('\n')[0] || m.params.exceptionDetails.text);
  if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') errors.push('console.error: ' + m.params.args.map((a) => a.value ?? a.description).join(' '));
  if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error' && !/favicon|401|503/.test(m.params.entry.text + m.params.entry.url)) errors.push('log: ' + m.params.entry.text + ' ' + (m.params.entry.url || ''));
});
const cdp = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const evalJs = async (expr) => (await cdp('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true })).result?.result?.value;
await cdp('Runtime.enable'); await cdp('Log.enable'); await cdp('Network.enable'); await cdp('Page.enable');
await cdp('Network.setCookie', { name: 'ga_sid', value: sid, url: BASE, httpOnly: true, sameSite: 'Strict' });
// Optional: UI_THEME=light|dark runs every page and dialog in that theme (checked after each page loads).
const THEME = process.env.UI_THEME;
if (THEME) { await cdp('Page.navigate', { url: `${BASE}/app/` }); await sleep(1500); await evalJs(`localStorage.setItem('ga-theme', '${THEME}'); window.GATheme?.set('${THEME}')`); }

const routes = ['overview', 'usage', 'protect', 'crew', 'gateway/providers', 'gateway/routes', 'gateway/keys', 'gateway/guardrails', 'gateway/playground', 'gateway/spend', 'access/users', 'access/teams', 'access/requests', 'access/sign-in', 'mcp', 'trust'];
const dialogs = { 'gateway/providers': ['#add', '[data-ed]'], 'gateway/keys': ['#add', '[data-ed]'], 'gateway/guardrails': ['#add', '[data-ed]'], 'access/users': ['#nu', '[data-ed]', '[data-pw]'], 'access/teams': ['#nt', '[data-ed]'], 'access/sign-in': ['#add-entra', '#add-oidc'], 'usage': ['#ask'], 'trust': ['[data-add="passphrase"]', '[data-add="aws-kms"]'], 'protect': [] };
let failed = 0;
// Optional: UI_SHOTS=<folder> saves a 1280x900 screenshot of every page and dialog (layout review).
const SHOTS = process.env.UI_SHOTS;
const shot = async (name) => { if (!SHOTS) return; const { data } = (await cdp('Page.captureScreenshot', { format: 'png' })).result || {}; if (data) (await import('node:fs')).writeFileSync(`${SHOTS}/${name.replace(/[^\w-]+/g, '_')}.png`, Buffer.from(data, 'base64')); };
if (SHOTS) await cdp('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
for (const r of routes) {
  const before = errors.length;
  await cdp('Page.navigate', { url: `${BASE}/app/#/${r}` }); await sleep(2200);
  if (THEME && (await evalJs('document.documentElement.dataset.theme')) !== THEME) errors.push(`theme not ${THEME} on ${r}`);
  const main = await evalJs(`(document.querySelector('#main')?.innerText || document.body.innerText || '').replace(/\\s+/g,' ').slice(0, 70)`);
  const banner = await evalJs(`document.querySelector('#main .banner.danger')?.innerText || ''`);
  await shot(r);
  for (const sel of dialogs[r] || []) {
    const opened = await evalJs(`(() => { const b = document.querySelector('${sel}'); if (!b) return 'missing'; b.click(); return 'clicked'; })()`);
    await sleep(r === 'gateway/providers' ? 2500 : 500); // provider dialogs probe the model server on open
    await shot(`${r}-${sel}`);
    const dlg = await evalJs(`document.querySelector('#dlg')?.open ? document.querySelector('#dlg h2')?.innerText : ''`);
    await evalJs(`document.querySelector('#dlg')?.open && document.querySelector('#dlg').close()`);
    console.log(`     dialog ${sel.padEnd(24)} ${opened === 'missing' ? 'button not present' : dlg ? '→ "' + dlg + '"' : '→ (no dialog)'}`);
  }
  const errs = errors.slice(before);
  const bad = errs.length || (banner && !/No recovery kit|auto-unlock key sits/.test(banner));
  if (bad) failed++;
  console.log(`${bad ? 'FAIL' : ' ok '} ${r.padEnd(20)} ${main}${banner ? '  [banner: ' + banner.slice(0, 80) + ']' : ''}`);
  for (const e of errs) console.log('       ↳ ' + e);
}
ws.close(); edge.kill();
console.log(failed ? `\n${failed} page(s) with errors` : '\nAll pages and dialogs rendered without errors');
process.exit(failed ? 1 : 0);
