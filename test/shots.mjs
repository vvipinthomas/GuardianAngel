// Documentation screenshots in Day and Night themes, from a seeded demo instance (test/demo.mjs).
// Usage: node test/shots.mjs <baseUrl> <sessionId> <jobId> <browserPath> <profileDir> <outDir>
// Writes <name>-light.webp and <name>-dark.webp for every view below.
import fs from 'node:fs';
import { spawn } from 'node:child_process';

const [BASE, SID, JOB, BROWSER, PROFILE, OUT] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const br = spawn(BROWSER, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-color-profile=srgb', `--user-data-dir=${PROFILE}`, '--remote-debugging-port=9334', 'about:blank'], { stdio: 'ignore' });
let target;
for (let i = 0; i < 100 && !target; i++) { await sleep(200); try { target = (await (await fetch('http://127.0.0.1:9334/json/list')).json()).find((t) => t.type === 'page'); } catch {} }
if (!target) { console.error('browser did not start'); br.kill(); process.exit(2); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0; const pending = new Map(); const errors = [];
ws.addEventListener('message', (ev) => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description?.split('\n')[0]); });
const cdp = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const evalJs = async (expression) => (await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;
await cdp('Runtime.enable'); await cdp('Page.enable'); await cdp('Network.enable'); await cdp('Network.setCacheDisabled', { cacheDisabled: true });
await cdp('Network.setCookie', { name: 'ga_sid', value: SID, url: BASE, httpOnly: true, sameSite: 'Strict' });

const VIEWS = [
  { name: 'overview', url: '/app/#/overview', w: 1440, h: 1000 },
  { name: 'crew-run', url: `/app/#/job/${JOB}`, w: 1440, h: 1000, full: 1700 },
  { name: 'mcp-quarantine', url: '/app/#/mcp', w: 1440, h: 1000 },
  { name: 'providers', url: '/app/#/gateway/providers', w: 1440, h: 900 },
  { name: 'spend', url: '/app/#/gateway/spend', w: 1440, h: 1000 },
  { name: 'trust', url: '/app/#/trust', w: 1440, h: 1000 },
  { name: 'mobile-run', url: `/app/#/job/${JOB}`, w: 390, h: 844, mobile: true },
  { name: 'home', url: '/', w: 1440, h: 900, site: true },
  { name: 'guide', url: '/guide/', w: 1440, h: 900, site: true },
  { name: 'design-system', url: '/design/', w: 1440, h: 1000, site: true },
  { name: 'review-design-full', url: '/design/', w: 1440, h: 1000, full: 7000, review: true },
  { name: 'review-home-full', url: '/', w: 1440, h: 1000, full: 9000, review: true },
  { name: 'review-guide-full', url: '/guide/', w: 1440, h: 1000, full: 4000, review: true },
];
const only = process.env.SHOTS_ONLY ? process.env.SHOTS_ONLY.split(',') : null;
for (const theme of ['light', 'dark']) {
  await cdp('Page.navigate', { url: `${BASE}/app/` }); await sleep(800);
  await evalJs(`localStorage.setItem('ga-theme', '${theme}'); window.GATheme?.set('${theme}')`);
  for (const v of VIEWS) {
    if (only ? !only.includes(v.name) : v.review) continue; // review-* views only on request
    await cdp('Emulation.setDeviceMetricsOverride', { width: v.w, height: v.h, deviceScaleFactor: v.mobile ? 2 : 1, mobile: !!v.mobile });
    await cdp('Page.navigate', { url: BASE + v.url }); await sleep(2600);
    if (v.full) {
      const hgt = await evalJs('Math.ceil(document.documentElement.scrollHeight)');
      await cdp('Emulation.setDeviceMetricsOverride', { width: v.w, height: Math.min(v.full, Math.max(v.h, hgt)), deviceScaleFactor: 1, mobile: false }); await sleep(600);
    }
    const got = await evalJs('document.documentElement.dataset.theme');
    const { data } = (await cdp('Page.captureScreenshot', { format: 'webp', quality: 88 })).result || {};
    if (!data) { console.log('FAIL', v.name, theme); continue; }
    const file = `${OUT}/${v.name}-${theme}.webp`; fs.writeFileSync(file, Buffer.from(data, 'base64'));
    console.log(`${got === theme ? ' ok ' : 'THEME?'} ${file} ${(fs.statSync(file).size / 1024).toFixed(0)} KB`);
  }
}
if (errors.length) console.log('script errors:\n  ' + [...new Set(errors)].join('\n  '));
ws.close(); br.kill();
