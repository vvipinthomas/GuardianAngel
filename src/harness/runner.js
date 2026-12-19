// Isolated runner for UNTRUSTED repository code (dependency install, build, test suites).
//
// Why it exists: a repository's test suite is code written by whoever can push to that repository. Running it in the
// GuardianAngel server's own container would let it read the keyring, the database and the server's environment
// (/proc/<pid>/environ), i.e. every provider key and the master secret. The runner is a separate container (same
// image, different user, no access to /data or /keyring, no GuardianAngel secrets in its environment) that shares only
// the work volume with the server. The server calls it over HTTP with a shared bearer token.
//
// Start (in its own container):  node src/harness/runner.js
// Env: GA_RUNNER_TOKEN (required, 32+ chars) · GA_WORK_DIR (default /work) · GA_RUNNER_PORT (default 4100)
//      GA_RUNNER_BIND (default 0.0.0.0) · GA_RUNNER_CONCURRENCY (default 2)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { sh, cleanEnv } from './forge.js';
import { safeEqual } from '../crypto.js';

const TOKEN = process.env.GA_RUNNER_TOKEN || '';
const WORK = path.resolve(process.env.GA_WORK_DIR || '/work');
const PORT = +(process.env.GA_RUNNER_PORT || 4100);
const BIND = process.env.GA_RUNNER_BIND || '0.0.0.0';
const MAX = Math.max(1, +(process.env.GA_RUNNER_CONCURRENCY || 2));
const MAX_TIMEOUT = 1800000;

// Refuse to start in a misconfigured container that would defeat the isolation.
const fatal = (m) => { console.error('GuardianAngel runner: ' + m); process.exit(1); };
if (TOKEN.length < 32) fatal('GA_RUNNER_TOKEN must be set (32+ characters, the same value the server uses).');
for (const k of ['GA_MASTER_SECRET', 'GA_MASTER_SECRET_FILE', 'GA_BOOTSTRAP_TOKEN', 'GA_INTERNAL_TOKEN']) if (process.env[k]) fatal(`${k} must not be set in the runner container.`);
for (const d of [process.env.GA_DATA_DIR || '/data', process.env.GA_KEYRING_DIR || '/keyring']) {
  try { fs.readdirSync(d); fatal(`the runner can read ${d}. Do not mount the server's data or keyring volumes into the runner.`); } catch (e) { if (e.code !== 'ENOENT' && e.code !== 'EACCES' && e.code !== 'EPERM') throw e; }
}
fs.mkdirSync(WORK, { recursive: true });
process.umask(0o002); // files the tests create stay writable by the server (shared group on the work volume)

let busy = 0;
function inside(rel) {
  const p = path.resolve(WORK, String(rel || ''));
  if (p !== WORK && !p.startsWith(WORK + path.sep)) return null;
  let real; try { real = fs.realpathSync(p); } catch { return null; }
  return real === WORK || real.startsWith(fs.realpathSync(WORK) + path.sep) ? real : null;
}
const reply = (res, status, body) => { res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(body)); };

const server = http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/health') return reply(res, 200, { ok: true, busy, max: MAX });
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ') || !safeEqual(auth.slice(7), TOKEN)) return reply(res, 401, { error: 'unauthorized' });
  if (req.method !== 'POST' || req.url !== '/run') return reply(res, 404, { error: 'not found' });
  let raw = ''; for await (const c of req) { raw += c; if (raw.length > 65536) return reply(res, 413, { error: 'body too large' }); }
  let j; try { j = JSON.parse(raw); } catch { return reply(res, 400, { error: 'invalid JSON' }); }
  const cwd = inside(j.dir);
  if (!cwd) return reply(res, 400, { error: 'dir must be an existing folder inside the work volume' });
  if (typeof j.cmd !== 'string' || !j.cmd.trim() || j.cmd.length > 4000) return reply(res, 400, { error: 'cmd required' });
  if (busy >= MAX) return reply(res, 429, { error: 'runner busy' });
  busy++;
  try {
    const timeout = Math.min(MAX_TIMEOUT, Math.max(1000, +j.timeout || 600000));
    const r = await sh('sh', ['-c', j.cmd], { cwd, env: cleanEnv({ NODE_ENV: 'test', PYTHONDONTWRITEBYTECODE: '1' }), timeout });
    reply(res, 200, { code: r.code, out: r.out.slice(-4e6), err: r.err.slice(-4e6) });
  } finally { busy--; }
});
server.requestTimeout = 0; server.headersTimeout = 30000;
server.listen(PORT, BIND, () => console.log(`GuardianAngel runner listening on ${BIND}:${PORT} · work ${WORK} · concurrency ${MAX}`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
