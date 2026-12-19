// GuardianAngel server — one process, no framework, secure defaults.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { openDb, all, get, run, id, now, audit, verifyAudit, setting, setSetting, tx, backupTo, closeDb, writeCount } from './db.js';
import * as KS from './keystore.js';
import { seal, open, randomToken, hashKey, publicKeys, verify, sha256, safeEqual } from './crypto.js';
import * as A from './auth.js';
import { PRESETS } from './gateway/providers.js';
import * as DISCOVER from './gateway/discover.js';
import { complete, embed, listAliases } from './gateway/router.js';
import { PROFILES, compileRule, keywordList, runRules, scrubText, RULE_KINDS, RULE_ACTIONS, RULE_STAGES } from './gateway/guardrails.js';
import { BUDGET_PERIODS, budgetFields, roll } from './gateway/budgets.js';
import { security, updateSecurity, gatewayIpAllowed } from './security.js';
import * as SSO from './sso.js';
import * as ACC from './accounts.js';
import * as MAIL from './mail.js';
import * as PORTAL from './portal.js';
import * as PRIVACY from './privacy.js';
import * as MCP from './mcp/gateway.js';
import { seedCrew, runAgent, stopRun, setKill, killed, onRunEvent, openRun } from './agents/runtime.js';
import { enqueue, onJobEvent, setDataDir, localRepoPath, workDir } from './harness/pipeline.js';
import { execMode } from './harness/baseline.js';
import { listRepos, whoami, parseRepoUrl, installWebhook, verifyGithubSig, verifyGitlabToken } from './harness/forge.js';
import { detectTools } from './harness/scanners.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const DATA = path.resolve(process.env.GA_DATA_DIR || path.join(ROOT, 'data'));
const PORT = +(process.env.PORT || 4000);
const HOST = process.env.GA_BIND || '0.0.0.0';
const PUBLIC_URL = (process.env.GA_PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const PUBLIC_ORIGIN = new URL(PUBLIC_URL).origin;
const ALLOWED_HOSTS = new Set((process.env.GA_ALLOWED_HOSTS || `localhost:${PORT},127.0.0.1:${PORT},${new URL(PUBLIC_URL).host}`).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));

// Key material: no secret file is required. See src/keystore.js for the slot model.
// GA_MASTER_SECRET(_FILE) is optional and only adds/uses an "env" slot (Cloudflare, Kubernetes, older installs).
const masterSecret = process.env.GA_MASTER_SECRET || (process.env.GA_MASTER_SECRET_FILE && fs.existsSync(process.env.GA_MASTER_SECRET_FILE) ? fs.readFileSync(process.env.GA_MASTER_SECRET_FILE, 'utf8').trim() : '') || null; // nosemgrep: node_secret — read from the environment / a mounted secret, never hard-coded
const KEYRING = path.resolve(process.env.GA_KEYRING_DIR || path.join(ROOT, 'keyring'));
let READY = false;
process.umask(0o007); // nothing GuardianAngel writes is world-readable; the work volume is shared with the runner by group
function afterUnlock() {
  openDb(DATA); setDataDir(DATA); seedCrew(); PRIVACY.scheduleRetention();
  if (!setting('policy')) setSetting('policy', { routing: 'ordered', piiOnlyZeroRetention: false, allowedRegions: [], cacheTtlSec: 600, timeoutSec: 120, maxParallelJobs: 2, minRiskToFix: 10, openPRs: true, mcpAutoApproveClean: false, mcpRequireHttps: false });
  if (!setting('webhook_secret')) setSetting('webhook_secret', seal(randomToken(32), 'webhook'));
  if (process.env.GA_RESET_BOOTSTRAP === '1') A.resetBootstrap();
  // Managed platforms can't show a one-time log token comfortably: let the operator supply it as a secret.
  const envBoot = process.env.GA_BOOTSTRAP_TOKEN;
  if (envBoot && envBoot.length >= 24 && get('SELECT COUNT(*) c FROM users').c === 0) setSetting('bootstrap_hash', sha256(envBoot));
  const boot = envBoot ? null : A.bootstrapToken();
  if (boot) console.log(`\n  ┌──────────────────────────────────────────────────────────────┐\n  │ GuardianAngel first-run setup                                │\n  │ Open ${PUBLIC_URL.padEnd(56)}│\n  │ One-time bootstrap token: ${boot.padEnd(35)}│\n  └──────────────────────────────────────────────────────────────┘\n`);
  const em = execMode();
  if (em === 'local') console.warn('  ! GA_ALLOW_LOCAL_EXEC=1: repository tests run inside this container and could read its keys and data. Use the isolated runner (GA_RUNNER_URL) in production.');
  else if (em === 'off') console.log('  i No isolated runner (GA_RUNNER_URL): repository tests are not executed; fixes are verified by feature inventory and flagged for review.');
  READY = true;
}
const vaultInit = await KS.initVault({ dataDir: DATA, keyringDir: KEYRING, masterSecret });
if (vaultInit.unlocked) {
  afterUnlock();
  const st = KS.status();
  if (vaultInit.created || vaultInit.migrated) audit('system', vaultInit.created ? 'keystore.created' : 'keystore.migrated', st.kid, { slots: st.slots.map((s) => s.type) });
  if (st.slots.some((s) => s.type === 'auto') && st.autoBesideData) console.warn('  ! The auto-unlock key is in the data directory. Set GA_KEYRING_DIR to a separate volume so a copy of the data alone cannot be opened.');
  if (!st.slots.some((s) => s.type === 'recovery')) console.log('  i No recovery kit yet: an admin can create one in Trust → Encryption.');
} else {
  console.log(`\n  ┌──────────────────────────────────────────────────────────────┐\n  │ GuardianAngel is LOCKED                                      │\n  │ No unattended key slot could unlock the keys.                │\n  │ Open ${PUBLIC_URL.padEnd(56)}│\n  │ and enter an admin passphrase or the recovery code.          │\n  └──────────────────────────────────────────────────────────────┘`);
  for (const a of vaultInit.attempts) console.log(`  - ${a.slot}: ${a.error}`);
}

// ---------------- helpers ----------------
const SEC_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin',
  ...(PUBLIC_URL.startsWith('https') ? { 'strict-transport-security': 'max-age=63072000; includeSubDomains' } : {}),
};
function send(res, status, body, headers = {}) {
  if (res.headersSent) return;
  const isObj = typeof body === 'object' && !(body instanceof Buffer);
  res.writeHead(status, { ...SEC_HEADERS, 'cache-control': 'no-store', 'content-type': isObj ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8', ...headers });
  res.end(isObj ? JSON.stringify(body) : body);
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > limit) { reject(Object.assign(new Error('Body too large'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks))); req.on('error', reject);
  });
}
const json = (buf) => { if (!buf.length) return {}; try { return JSON.parse(buf); } catch { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); } };
// Client IP for allow-lists, rate limits and audit. Proxy headers are trusted only when the operator says so:
//   GA_TRUST_PROXY=1           a reverse proxy that REPLACES X-Forwarded-For (Caddy, nginx with $remote_addr, the
//                              GuardianAngel Cloudflare Worker): first entry.
//   GA_TRUST_PROXY=cloudflare  Cloudflare Tunnel / proxied DNS: CF-Connecting-IP, which Cloudflare's edge always sets
//                              itself. (Cloudflare APPENDS to a client-sent X-Forwarded-For, so its first entry is forgeable.)
const ipOf = (req) => {
  const mode = process.env.GA_TRUST_PROXY;
  if (mode === 'cloudflare') return String(req.headers['cf-connecting-ip'] || '').trim() || req.socket.remoteAddress;
  if (mode === '1') return String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
  return req.socket.remoteAddress;
};
const parse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };
const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
const strArr = (v) => (Array.isArray(v) ? v : String(v || '').split(',')).map((s) => String(s).trim()).filter(Boolean);

// ---------------- routes ----------------
const routes = [];
const R = (method, pattern, handler, opt = {}) => routes.push({ method, re: new RegExp('^' + pattern.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), handler, opt });

R('GET', '/health', () => (READY ? { ok: true, version: VERSION, killswitch: killed() } : { ok: true, locked: true, version: VERSION }), { auth: 'none' });

// ---- keystore: unlock while locked; slot management (admin) ----
R('GET', '/api/vault/state', () => ({ locked: !READY }), { auth: 'none' });
R('POST', '/api/vault/unlock', ({ req, body }) => {
  if (READY) return { unlocked: true };
  limitIp(req, 'unlock', 10, 'Too many unlock attempts from this address. Wait a few minutes.');
  const r = KS.unlock(body.secret);
  afterUnlock(); audit('system', 'keystore.unlocked', KS.status().kid, { by: r.by, ip: ipOf(req) });
  return { unlocked: true };
}, { auth: 'none' });
R('GET', '/api/vault', () => KS.status(), { perm: '*' });
R('POST', '/api/vault/slots', async ({ s, body }) => {
  const r = await KS.addSlot(body || {});
  audit(s.email, 'keystore.slot_added', r.id, { type: body.type, label: body.label || '', ref: body.keyId || body.name || '' });
  return r;
}, { perm: '*' });
R('DELETE', '/api/vault/slots/:id', ({ s, p }) => { const r = KS.removeSlot(p.id); audit(s.email, 'keystore.slot_removed', p.id, r); return r; }, { perm: '*' });
R('GET', '/api/setup', () => ({ needsSetup: get('SELECT COUNT(*) c FROM users').c === 0 }), { auth: 'none' });
R('POST', '/api/setup', ({ body }) => { A.createFirstAdmin(body); return { ok: true }; }, { auth: 'none' });
// Per-IP sliding-window limits for unauthenticated endpoints (sign-in, registration, password reset).
const ipHits = new Map();
function limitIp(req, bucket, max, msg) {
  const k = bucket + '|' + ipOf(req); const hits = (ipHits.get(k) || []).filter((t) => t > now() - 600000);
  if (hits.length >= max) throw A.httpErr(429, msg || 'Too many attempts from this address. Try again in a few minutes.');
  hits.push(now()); ipHits.set(k, hits); if (ipHits.size > 20000) ipHits.clear();
}
const sessionCookie = (sid) => `ga_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.round(A.sessionMs() / 1000)}${PUBLIC_URL.startsWith('https') ? '; Secure' : ''}`;
const redirect = (res, to, cookies = []) => { res.writeHead(302, { ...SEC_HEADERS, 'cache-control': 'no-store', location: to, ...(cookies.length ? { 'set-cookie': cookies } : {}) }); res.end(); };
R('POST', '/api/login', ({ body, req, res }) => {
  limitIp(req, 'login', 20, 'Too many sign-in attempts from this address. Try again in a few minutes.');
  const r = A.login(body, ipOf(req));
  res.setHeader('set-cookie', sessionCookie(r.sid));
  return { csrf: r.csrf, mfaRequired: r.mfaRequired, mustEnrollMfa: r.mustEnrollMfa };
}, { auth: 'none' });
R('POST', '/api/logout', ({ s, res }) => { A.logout(s); res.setHeader('set-cookie', 'ga_sid=; Path=/; Max-Age=0'); return { ok: true }; }, { auth: 'session', allowNoMfa: true });
R('GET', '/api/me', ({ s }) => {
  const u = roll('user', get('SELECT * FROM users WHERE id=?', s.user_id));
  const team = u.team_id ? get('SELECT name, budget, spent, budget_period FROM teams WHERE id=?', u.team_id) : null;
  return { email: s.email, name: u.name, role: s.role, mfa: !!s.totp_on, mfaOk: !!s.mfa_ok, mustEnrollMfa: A.needsMfaEnrollment(s), csrf: s.csrf, via: s.via, hasPassword: String(u.pw).startsWith('scrypt$'),
    budget: { budget: u.budget, spent: u.spent, period: u.budget_period }, team, pending: PORTAL.pendingCounts(A.can(s.role, 'approve'), s.role === 'admin') };
}, { auth: 'session', allowNoMfa: true, noCsrf: true });

// ---- sign-in options, SSO, self-registration, password reset (public) ----
R('GET', '/api/auth/options', () => { const r = ACC.registration(); return { sso: SSO.publicProviders(), register: r.enabled ? { verifyEmail: r.verifyEmail, adminApproval: r.adminApproval, domains: r.allowedDomains } : null, forgotPassword: MAIL.smtpReady() }; }, { auth: 'none' });
R('GET', '/api/sso/:id/start', async ({ p, res, req }) => {
  limitIp(req, 'sso', 60);
  try { const r = await SSO.startSso(p.id, PUBLIC_URL); redirect(res, r.url, [`ga_sso=${r.browser}; HttpOnly; SameSite=Lax; Path=/api/sso; Max-Age=600${PUBLIC_URL.startsWith('https') ? '; Secure' : ''}`]); }
  catch (e) { redirect(res, '/app/?sso_error=' + encodeURIComponent(e.status ? e.message : 'Sign-in failed')); if (!e.status) console.error(e); }
}, { auth: 'none' });
R('GET', '/api/sso/callback', async ({ q, req, res }) => {
  const browser = /(?:^|;\s*)ga_sso=([^;]+)/.exec(req.headers.cookie || '')?.[1];
  const clear = 'ga_sso=; Path=/api/sso; Max-Age=0';
  try {
    const r = await SSO.finishSso(q, browser, PUBLIC_URL, ipOf(req));
    redirect(res, '/app/', [clear, sessionCookie(r.sid)]);
  } catch (e) { if (!e.status) console.error(e); redirect(res, '/app/?sso_error=' + encodeURIComponent(e.status ? e.message : 'Sign-in failed'), [clear]); }
}, { auth: 'none' });
R('POST', '/api/register', ({ req, body }) => { limitIp(req, 'register', 10); return ACC.register(body, PUBLIC_URL); }, { auth: 'none' });
R('GET', '/api/register/verify', ({ q, res }) => {
  try { const st = ACC.verifyEmail(q.token, PUBLIC_URL); redirect(res, `/app/?notice=${st === 'active' ? 'verified' : 'pending'}`); }
  catch (e) { redirect(res, '/app/?notice=link-invalid'); }
}, { auth: 'none' });
R('POST', '/api/password/forgot', ({ req, body }) => { limitIp(req, 'forgot', 5); return ACC.forgotPassword(body.email, PUBLIC_URL); }, { auth: 'none' });
R('POST', '/api/password/reset', ({ req, body }) => { limitIp(req, 'reset', 10); ACC.resetPassword(body.token, body.password); return { ok: true }; }, { auth: 'none' });

// ---- sign-in administration (admin) ----
R('GET', '/api/sso', () => ({ providers: SSO.listProviders(), redirectUri: `${PUBLIC_URL}/api/sso/callback` }), { perm: '*' });
R('POST', '/api/sso', ({ s, body }) => SSO.saveProvider(s.email, body), { perm: '*' });
R('DELETE', '/api/sso/:id', ({ s, p }) => { SSO.deleteProvider(s.email, p.id); return { ok: true }; }, { perm: '*' });
R('POST', '/api/sso/:id/test', async ({ p }) => {
  const pr = get('SELECT issuer FROM sso_providers WHERE id=?', p.id); if (!pr) throw A.httpErr(404, 'Provider not found');
  const cfg = await SSO.discover(pr.issuer); return { ok: true, issuer: cfg.issuer, authorization_endpoint: cfg.authorization_endpoint, token_endpoint: cfg.token_endpoint };
}, { perm: '*' });
R('GET', '/api/registration', () => ACC.registration(), { perm: '*' });
R('PUT', '/api/registration', ({ s, body }) => { const v = ACC.updateRegistration(body || {}); audit(s.email, 'registration.update', '', v); return v; }, { perm: '*' });
R('GET', '/api/smtp', () => MAIL.smtpPublic(), { perm: '*' });
R('PUT', '/api/smtp', ({ s, body }) => { const v = MAIL.updateSmtp(body || {}); audit(s.email, 'smtp.update', '', { ...v, passwordChanged: !!body.pass }); return v; }, { perm: '*' });
R('POST', '/api/smtp/test', async ({ s, body }) => { await MAIL.sendMail({ to: body.to || s.email, subject: 'GuardianAngel test email', text: 'Email from GuardianAngel is working.\n' }); audit(s.email, 'smtp.test', body.to || s.email); return { ok: true }; }, { perm: '*' });

// ---- self-service portal & budget requests ----
R('GET', '/api/portal', ({ s, q }) => PORTAL.portal(s, Math.min(90, Math.max(7, +q.days || 30))), { auth: 'session' });
R('POST', '/api/budget-requests', ({ s, body }) => PORTAL.createRequest(s, body, PUBLIC_URL), { auth: 'session' });
R('POST', '/api/budget-requests/:id/cancel', ({ s, p }) => { PORTAL.cancelRequest(s, p.id); return { ok: true }; }, { auth: 'session' });
R('GET', '/api/budget-requests', ({ q }) => PORTAL.listRequests(['pending', 'approved', 'denied', 'cancelled'].includes(q.status) ? q.status : ''), { perm: 'approve' });
R('POST', '/api/budget-requests/:id/decide', ({ s, p, body }) => PORTAL.decideRequest(s, p.id, body, PUBLIC_URL), { perm: 'approve' });
R('POST', '/api/me/password', ({ s, body }) => { A.changeOwnPassword(s, body.current, body.password); return { ok: true }; }, { auth: 'session' });
R('POST', '/api/mfa/verify', ({ s, body }) => { A.mfaVerify(s, body.code); return { ok: true }; }, { auth: 'session', allowNoMfa: true });
R('POST', '/api/mfa/enroll', ({ s }) => A.mfaEnrollStart(s), { auth: 'session', allowNoMfa: true });
R('POST', '/api/mfa/confirm', ({ s, body }) => { A.mfaEnrollConfirm(s, body.code); return { ok: true }; }, { auth: 'session', allowNoMfa: true });

// ---- overview ----
R('GET', '/api/overview', async () => {
  const since = now() - 30 * 86400000;
  const sp = get('SELECT COUNT(*) req, COALESCE(SUM(cost),0) cost, COALESCE(SUM(in_tok+out_tok),0) tok, COALESCE(SUM(redactions),0) red, SUM(CASE WHEN blocked IS NOT NULL AND blocked NOT IN (\'fallback\') THEN 1 ELSE 0 END) blocked, SUM(cache) cached FROM spend WHERE ts>?', since);
  const daily = all(`SELECT strftime('%Y-%m-%d', ts/1000, 'unixepoch') d, COUNT(*) n, SUM(cost) c FROM spend WHERE ts>? GROUP BY d ORDER BY d`, since);
  const open = get(`SELECT COUNT(*) n FROM findings f JOIN jobs j ON j.id=f.job_id WHERE f.status IN ('open','advisory') AND j.id IN (SELECT id FROM jobs j2 WHERE j2.repo_id=j.repo_id ORDER BY created DESC LIMIT 1)`).n;
  const fixed = get(`SELECT COUNT(*) n FROM findings WHERE status='fixed'`).n;
  const sev = all(`SELECT f.severity, COUNT(*) n FROM findings f WHERE f.status IN ('open','advisory') AND f.job_id IN (SELECT (SELECT id FROM jobs j WHERE j.repo_id=r.id ORDER BY created DESC LIMIT 1) FROM repos r) GROUP BY f.severity`);
  const mttr = get(`SELECT AVG(updated-created) a FROM jobs WHERE status IN ('awaiting-review','patch-ready')`).a;
  return { gateway: sp, daily, repos: get('SELECT COUNT(*) n FROM repos').n, openFindings: open, fixedFindings: fixed, severity: sev, mttrSec: mttr ? Math.round(mttr / 1000) : null,
    prs: get(`SELECT COUNT(*) n FROM jobs WHERE status='awaiting-review'`).n, mcp: { servers: get('SELECT COUNT(*) n FROM mcp_servers').n, quarantined: get(`SELECT COUNT(*) n FROM mcp_tools WHERE status='quarantined'`).n, approved: get(`SELECT COUNT(*) n FROM mcp_tools WHERE status='approved'`).n },
    agents: get('SELECT COUNT(*) n FROM agents').n, killswitch: killed(), scanners: await detectTools(), pqc: { kid: publicKeys().kid, algorithms: ['ML-KEM-768 + X25519 (FIPS 203)', 'ML-DSA-65 (FIPS 204)', 'AES-256-GCM', 'HKDF-SHA-256'] },
    jobs: all(`SELECT j.id, j.status, j.stage, j.updated, j.summary, r.name repo FROM jobs j JOIN repos r ON r.id=j.repo_id ORDER BY j.created DESC LIMIT 8`).map((j) => ({ ...j, summary: parse(j.summary, {}) })) };
}, { perm: 'read' });

// ---- providers & routes ----
R('GET', '/api/presets', () => PRESETS, { perm: 'read' });
R('GET', '/api/providers', () => all('SELECT id,name,kind,base_url,region,zero_retention,enabled,created, key_sealed IS NOT NULL has_key FROM providers ORDER BY name'), { perm: 'read' });
R('POST', '/api/providers', ({ s, body }) => {
  if (!PRESETS[body.kind]) throw A.httpErr(400, 'Unknown provider kind');
  if (!/^[\w.-]{2,40}$/.test(body.name || '')) throw A.httpErr(400, 'Name: 2-40 letters/digits/._-');
  const base = body.base_url || PRESETS[body.kind].base; try { new URL(base); } catch { throw A.httpErr(400, 'Invalid base URL'); }
  const pid = body.id || id('p_');
  const exists = get('SELECT * FROM providers WHERE id=?', pid);
  const extra = JSON.stringify(pick(body.extra || {}, ['apiVersion', 'region']));
  // Data residency needs every provider's region. Bedrock's is in its endpoint; others must be set by the admin.
  body.region = String(body.region || (body.kind === 'bedrock' ? (/bedrock-runtime(?:-fips)?\.([a-z0-9-]+)\./.exec(base)?.[1] || body.extra?.region || '') : '')).trim().toLowerCase().slice(0, 40);
  if (exists) run('UPDATE providers SET name=?, kind=?, base_url=?, extra=?, region=?, zero_retention=?, enabled=? WHERE id=?', body.name, body.kind, base, extra, body.region || '', body.zero_retention ? 1 : 0, body.enabled === false ? 0 : 1, pid);
  else run('INSERT INTO providers(id,name,kind,base_url,extra,region,zero_retention,created) VALUES(?,?,?,?,?,?,?,?)', pid, body.name, body.kind, base, extra, body.region || '', body.zero_retention ? 1 : 0, now());
  if (body.api_key) run('UPDATE providers SET key_sealed=? WHERE id=?', seal(body.api_key, 'provider:' + pid), pid);
  audit(s.email, exists ? 'provider.update' : 'provider.create', body.name, { kind: body.kind, keyRotated: !!body.api_key });
  return { id: pid };
}, { perm: 'gateway' });
// Connection test, model discovery and loading. The key comes from the form, or the saved (sealed) key when editing.
const provTarget = (body) => {
  const saved = body.id ? get('SELECT * FROM providers WHERE id=?', body.id) : null;
  if (body.id && !saved) throw A.httpErr(404, 'Provider not found');
  const kind = body.kind || saved?.kind;
  if (!PRESETS[kind]) throw A.httpErr(400, 'Unknown provider kind');
  const base_url = String(body.base_url || saved?.base_url || PRESETS[kind].base).trim();
  const key = body.api_key || (saved?.key_sealed ? open(saved.key_sealed, 'provider:' + saved.id) : '');
  return { kind, base_url, key, extra: saved?.extra || JSON.stringify(pick(body.extra || {}, ['apiVersion', 'region'])) };
};
const modelId = (m) => { const v = String(m || '').trim(); if (!/^[\w.:\/@+-]{1,200}$/.test(v)) throw A.httpErr(400, 'Model id required'); return v; };
R('POST', '/api/providers/discover', async ({ body }) => DISCOVER.discover(provTarget(body)), { perm: 'gateway' });
R('POST', '/api/providers/load', async ({ s, body }) => {
  const t = provTarget(body); const model = modelId(body.model);
  const r = await DISCOVER.loadModel({ kind: t.kind, base: t.base_url, key: t.key, model });
  audit(s.email, 'provider.model_load', model, { kind: t.kind, ms: r.ms });
  return r;
}, { perm: 'gateway' });
R('POST', '/api/providers/test', async ({ body }) => {
  const t = provTarget(body); const model = modelId(body.model);
  try { return await DISCOVER.testChat({ kind: t.kind, base_url: t.base_url, extra: t.extra }, t.key, model); }
  catch (e) { return { ok: false, error: String(e.message || e).slice(0, 600) }; }
}, { perm: 'gateway' });
// Create gateway routes for discovered models in one step (alias = model id unless given; existing ones are skipped).
R('POST', '/api/providers/:id/routes', ({ s, p, body }) => {
  if (!get('SELECT 1 FROM providers WHERE id=?', p.id)) throw A.httpErr(404, 'Provider not found');
  const items = (Array.isArray(body.models) ? body.models : []).slice(0, 200);
  const made = [], skipped = [];
  tx(() => { for (const it of items) {
    const upstream = modelId(typeof it === 'string' ? it : it.id), alias = String((typeof it === 'object' && it.alias) || upstream.replace(/[^\w.:\/-]/g, '-')).trim();
    if (!/^[\w.:\/@+-]{1,80}$/.test(alias)) throw A.httpErr(400, 'Invalid alias: ' + alias.slice(0, 80));
    if (get('SELECT 1 FROM routes WHERE alias=? AND provider_id=? AND upstream=?', alias, p.id, upstream)) { skipped.push(alias); continue; }
    run('INSERT INTO routes(id,alias,provider_id,upstream,ord,in_cost,out_cost) VALUES(?,?,?,?,?,?,?)', id('r_'), alias, p.id, upstream, 0, 0, 0);
    made.push(alias);
  } });
  if (made.length) audit(s.email, 'route.create_bulk', p.id, { aliases: made });
  return { created: made, skipped };
}, { perm: 'gateway' });
R('DELETE', '/api/providers/:id', ({ s, p }) => { run('DELETE FROM providers WHERE id=?', p.id); audit(s.email, 'provider.delete', p.id); return { ok: true }; }, { perm: 'gateway' });
R('GET', '/api/routes', () => all('SELECT r.*, p.name provider FROM routes r JOIN providers p ON p.id=r.provider_id ORDER BY alias, ord'), { perm: 'read' });
R('POST', '/api/routes', ({ s, body }) => {
  if (!/^[\w.:\/-]{1,80}$/.test(body.alias || '') || !body.upstream || !get('SELECT 1 FROM providers WHERE id=?', body.provider_id)) throw A.httpErr(400, 'alias, provider_id and upstream are required');
  const rid = id('r_');
  run('INSERT INTO routes(id,alias,provider_id,upstream,ord,in_cost,out_cost) VALUES(?,?,?,?,?,?,?)', rid, body.alias, body.provider_id, body.upstream, +body.ord || 0, +body.in_cost || 0, +body.out_cost || 0);
  audit(s.email, 'route.create', body.alias, pick(body, ['provider_id', 'upstream', 'ord']));
  return { id: rid };
}, { perm: 'gateway' });
R('DELETE', '/api/routes/:id', ({ s, p }) => { run('DELETE FROM routes WHERE id=?', p.id); audit(s.email, 'route.delete', p.id); return { ok: true }; }, { perm: 'gateway' });

// ---- virtual keys ----
R('GET', '/api/keys', ({ s }) => {
  const mine = !A.can(s.role, 'gateway');
  return all(`SELECT k.id,k.name,k.prefix,k.owner,k.team,k.team_id,t.name team_name,k.models,k.budget,k.spent,k.budget_period,k.period_start,k.rpm,k.tpm,k.mcp_tools,k.profile,k.guardrails,k.expires,k.revoked,k.created
    FROM vkeys k LEFT JOIN teams t ON t.id=k.team_id ${mine ? 'WHERE k.owner=?' : ''} ORDER BY k.created DESC`, ...(mine ? [s.email] : []))
    .map((k) => roll('key', k));
}, { perm: 'read' });
const optInRules = (v) => { const names = strArr(v); const known = new Set(all('SELECT name FROM guardrail_rules').map((r) => r.name)); const bad = names.filter((n) => !known.has(n)); if (bad.length) throw A.httpErr(400, `Unknown guardrail: ${bad.join(', ')}`); return JSON.stringify(names); };
const teamOrNull = (v) => { if (!v) return null; if (!get('SELECT 1 FROM teams WHERE id=?', v)) throw A.httpErr(400, 'Unknown team'); return v; };
const posInt = (v, d) => { const n = Math.round(+v); return Number.isFinite(n) && n > 0 ? n : d; };
R('POST', '/api/keys', ({ s, body }) => {
  const admin = A.can(s.role, 'gateway');
  if (!admin && !A.can(s.role, 'keys:own')) throw A.httpErr(403, 'Forbidden');
  const pol = security();
  const tok = 'sk-ga-' + randomToken(30); const kid = id('k_');
  const profile = PROFILES[body.profile] ? body.profile : 'strict';
  const b = budgetFields({ ...body, budget: body.budget === undefined || body.budget === '' ? (admin ? 0 : Math.min(10, pol.devKeyBudgetCap || 10)) : body.budget });
  if (!admin && pol.devKeyBudgetCap > 0 && (b.budget === 0 || b.budget > pol.devKeyBudgetCap)) throw A.httpErr(400, `Your keys need a budget between $0.01 and $${pol.devKeyBudgetCap}`);
  let days = +body.expiresDays || 0;
  if (pol.maxKeyDays) { if (!days) days = pol.maxKeyDays; if (days > pol.maxKeyDays) throw A.httpErr(400, `Keys must expire within ${pol.maxKeyDays} days (security policy)`); }
  let owner = s.email;
  if (admin && body.owner) { owner = String(body.owner).trim().toLowerCase(); if (!get('SELECT 1 FROM users WHERE email=?', owner)) throw A.httpErr(400, 'Owner must be an existing user'); }
  const team_id = admin ? teamOrNull(body.team_id) : null;
  run('INSERT INTO vkeys(id,name,key_hash,prefix,owner,team,team_id,models,budget,budget_period,rpm,tpm,mcp_tools,profile,guardrails,expires,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    kid, String(body.name || 'key').slice(0, 60), hashKey(tok), tok.slice(0, 12), owner, '', team_id, JSON.stringify(strArr(body.models)), b.budget, b.budget_period, posInt(body.rpm, 60), posInt(body.tpm, 100000), JSON.stringify(strArr(body.mcp_tools)), profile, optInRules(body.guardrails), days ? now() + days * 86400000 : 0, now());
  audit(s.email, 'key.create', kid, { name: body.name, owner, team_id, profile, budget: b.budget, budget_period: b.budget_period, expiresDays: days });
  return { id: kid, key: tok, note: 'Shown once. GuardianAngel stores only a hash.' };
}, { perm: 'read' });
R('PUT', '/api/keys/:id', ({ s, p, body }) => {
  const k = get('SELECT * FROM vkeys WHERE id=?', p.id); if (!k) throw A.httpErr(404, 'Key not found');
  const b = budgetFields(body, k);
  const v = { name: body.name !== undefined ? String(body.name).slice(0, 60) : k.name, team_id: body.team_id !== undefined ? teamOrNull(body.team_id) : k.team_id,
    models: body.models !== undefined ? JSON.stringify(strArr(body.models)) : k.models, budget: b.budget, budget_period: b.budget_period,
    rpm: body.rpm !== undefined ? posInt(body.rpm, k.rpm) : k.rpm, tpm: body.tpm !== undefined ? posInt(body.tpm, k.tpm) : k.tpm,
    mcp_tools: body.mcp_tools !== undefined ? JSON.stringify(strArr(body.mcp_tools)) : k.mcp_tools, profile: PROFILES[body.profile] ? body.profile : k.profile,
    guardrails: body.guardrails !== undefined ? optInRules(body.guardrails) : k.guardrails };
  run('UPDATE vkeys SET name=?, team_id=?, models=?, budget=?, budget_period=?, rpm=?, tpm=?, mcp_tools=?, profile=?, guardrails=?, period_start=? WHERE id=?',
    v.name, v.team_id, v.models, v.budget, v.budget_period, v.rpm, v.tpm, v.mcp_tools, v.profile, v.guardrails, v.budget_period !== k.budget_period ? -1 : k.period_start, p.id);
  audit(s.email, 'key.update', p.id, { ...v, models: JSON.parse(v.models), guardrails: JSON.parse(v.guardrails), mcp_tools: JSON.parse(v.mcp_tools) });
  return { ok: true };
}, { perm: 'gateway' });
R('POST', '/api/keys/:id/revoke', ({ s, p }) => { run('UPDATE vkeys SET revoked=1 WHERE id=?', p.id); audit(s.email, 'key.revoke', p.id); return { ok: true }; }, { perm: 'gateway' });
R('GET', '/api/spend', ({ q }) => {
  const since = now() - (+q.days || 7) * 86400000;
  return { byModel: all('SELECT alias, provider, COUNT(*) n, SUM(cost) cost, SUM(in_tok) inp, SUM(out_tok) outp, AVG(latency) lat FROM spend WHERE ts>? GROUP BY alias, provider ORDER BY cost DESC', since),
    byKey: all('SELECT s.key_id, COALESCE(k.name, s.key_id) name, COUNT(*) n, SUM(s.cost) cost FROM spend s LEFT JOIN vkeys k ON k.id=s.key_id WHERE s.ts>? GROUP BY s.key_id ORDER BY cost DESC', since),
    byUser: all('SELECT user_email name, COUNT(*) n, SUM(cost) cost FROM spend WHERE ts>? AND user_email IS NOT NULL GROUP BY user_email ORDER BY cost DESC', since),
    byTeam: all('SELECT s.team_id, COALESCE(t.name, s.team_id) name, COUNT(*) n, SUM(s.cost) cost FROM spend s LEFT JOIN teams t ON t.id=s.team_id WHERE s.ts>? AND s.team_id IS NOT NULL GROUP BY s.team_id ORDER BY cost DESC', since),
    recent: all('SELECT ts,key_id,user_email,alias,provider,model,in_tok,out_tok,cost,latency,status,redactions,blocked,cache,guardrails FROM spend ORDER BY id DESC LIMIT 100') };
}, { perm: 'read' });

// ---- teams (budgets, model allow-lists, opt-in guardrails) ----
R('GET', '/api/teams', () => all(`SELECT t.*, (SELECT COUNT(*) FROM users u WHERE u.team_id=t.id) members, (SELECT COUNT(*) FROM vkeys k WHERE k.team_id=t.id AND k.revoked=0) keys FROM teams t ORDER BY t.name`)
  .map((t) => ({ ...roll('team', t), models: parse(t.models, []), guardrails: parse(t.guardrails, []) })), { perm: 'read' });
R('POST', '/api/teams', ({ s, body }) => {
  const name = String(body.name || '').trim();
  if (!/^[\w .-]{2,40}$/.test(name)) throw A.httpErr(400, 'Team name: 2–40 letters, digits, spaces or ._-');
  const ex = body.id ? get('SELECT * FROM teams WHERE id=?', body.id) : null;
  if (body.id && !ex) throw A.httpErr(404, 'Team not found');
  const clash = get('SELECT id FROM teams WHERE name=?', name); if (clash && clash.id !== ex?.id) throw A.httpErr(409, 'A team with this name exists');
  const b = budgetFields(body, ex || {});
  const models = JSON.stringify(strArr(body.models)), guardrails = optInRules(body.guardrails), description = String(body.description || '').slice(0, 200);
  let tid = ex?.id;
  if (ex) run('UPDATE teams SET name=?, description=?, budget=?, budget_period=?, models=?, guardrails=?, period_start=? WHERE id=?', name, description, b.budget, b.budget_period, models, guardrails, b.budget_period !== ex.budget_period ? -1 : ex.period_start, ex.id);
  else { tid = id('t_'); run('INSERT INTO teams(id,name,description,budget,budget_period,models,guardrails,created) VALUES(?,?,?,?,?,?,?,?)', tid, name, description, b.budget, b.budget_period, models, guardrails, now()); }
  audit(s.email, ex ? 'team.update' : 'team.create', name, { budget: b.budget, budget_period: b.budget_period, models: JSON.parse(models), guardrails: JSON.parse(guardrails) });
  return { id: tid };
}, { perm: 'gateway' });
R('DELETE', '/api/teams/:id', ({ s, p }) => {
  const t = get('SELECT * FROM teams WHERE id=?', p.id); if (!t) throw A.httpErr(404, 'Team not found');
  tx(() => { run('UPDATE users SET team_id=NULL WHERE team_id=?', p.id); run('UPDATE vkeys SET team_id=NULL WHERE team_id=?', p.id); run('DELETE FROM teams WHERE id=?', p.id); });
  audit(s.email, 'team.delete', t.name); return { ok: true };
}, { perm: 'gateway' });

// ---- custom guardrail rules ----
R('GET', '/api/guardrails', () => {
  const since = now() - 30 * 86400000;
  const hits = {}; for (const r of all('SELECT guardrails, blocked FROM spend WHERE ts>? AND guardrails IS NOT NULL', since)) for (const n of parse(r.guardrails, [])) hits[n] = (hits[n] || 0) + 1;
  return { rules: all('SELECT * FROM guardrail_rules ORDER BY name').map((r) => ({ ...r, hits30d: hits[r.name] || 0 })), profiles: PROFILES, kinds: RULE_KINDS, actions: RULE_ACTIONS, stages: RULE_STAGES };
}, { perm: 'read' });
R('POST', '/api/guardrails', ({ s, body }) => {
  const name = String(body.name || '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(name)) throw A.httpErr(400, 'Rule name: 2–41 lowercase letters, digits or dashes');
  if (!RULE_KINDS.includes(body.kind) || !RULE_ACTIONS.includes(body.action) || !RULE_STAGES.includes(body.stage)) throw A.httpErr(400, 'kind, action and stage are required');
  const pattern = body.kind === 'keywords' ? keywordList(body.pattern).join('\n') : String(body.pattern || '');
  compileRule(body.kind, pattern);
  if (body.kind === 'regex' && new RegExp(pattern, 'i').test('')) throw A.httpErr(400, 'This pattern matches empty text, so it would match every request');
  const ex = body.id ? get('SELECT * FROM guardrail_rules WHERE id=?', body.id) : null;
  if (body.id && !ex) throw A.httpErr(404, 'Rule not found');
  const clash = get('SELECT id FROM guardrail_rules WHERE name=?', name); if (clash && clash.id !== ex?.id) throw A.httpErr(409, 'A rule with this name exists');
  const v = [name, body.kind, pattern, body.action, body.stage, body.default_on === false ? 0 : 1, body.enabled === false ? 0 : 1, String(body.message || '').slice(0, 200)];
  let rid = ex?.id;
  tx(() => {
    if (ex) {
      run('UPDATE guardrail_rules SET name=?, kind=?, pattern=?, action=?, stage=?, default_on=?, enabled=?, message=? WHERE id=?', ...v, ex.id);
      if (ex.name !== name) for (const t of ['vkeys', 'teams']) for (const row of all(`SELECT id, guardrails FROM ${t} WHERE guardrails LIKE ?`, `%"${ex.name}"%`)) run(`UPDATE ${t} SET guardrails=? WHERE id=?`, JSON.stringify(parse(row.guardrails, []).map((n) => (n === ex.name ? name : n))), row.id);
    } else { rid = id('g_'); run('INSERT INTO guardrail_rules(id,name,kind,pattern,action,stage,default_on,enabled,message,created) VALUES(?,?,?,?,?,?,?,?,?,?)', rid, ...v, now()); }
  });
  audit(s.email, ex ? 'guardrail.update' : 'guardrail.create', name, { kind: body.kind, action: body.action, stage: body.stage, default_on: !!v[5], enabled: !!v[6], pattern_sha256: sha256(pattern) });
  return { id: rid };
}, { perm: 'gateway' });
R('DELETE', '/api/guardrails/:id', ({ s, p }) => {
  const r = get('SELECT * FROM guardrail_rules WHERE id=?', p.id); if (!r) throw A.httpErr(404, 'Rule not found');
  tx(() => {
    for (const t of ['vkeys', 'teams']) for (const row of all(`SELECT id, guardrails FROM ${t} WHERE guardrails LIKE ?`, `%"${r.name}"%`)) run(`UPDATE ${t} SET guardrails=? WHERE id=?`, JSON.stringify(parse(row.guardrails, []).filter((n) => n !== r.name)), row.id);
    run('DELETE FROM guardrail_rules WHERE id=?', p.id);
  });
  audit(s.email, 'guardrail.delete', r.name); return { ok: true };
}, { perm: 'gateway' });
// Dry run: what would happen to this text, without calling any model.
R('POST', '/api/guardrails/test', ({ body }) => {
  const text = String(body.text || '').slice(0, 20000);
  const stage = body.stage === 'output' ? 'output' : 'input';
  const rules = all('SELECT * FROM guardrail_rules WHERE enabled=1 ORDER BY name').filter((r) => r.default_on || strArr(body.optIn).includes(r.name));
  const c = runRules(text, rules, stage);
  if (c.blocked || stage === 'output') return { stage, hits: c.hits, blocked: c.blocked?.name || null, message: c.blocked?.message || '', text: c.text };
  const profile = PROFILES[body.profile] ? body.profile : 'strict';
  const sc = scrubText(c.text, profile);
  const p = PROFILES[profile];
  const builtIn = sc.secrets.length && p.secrets === 'block' ? 'credentials' : sc.injection.score >= p.injectionThreshold && p.injection === 'block' ? 'prompt injection' : null;
  return { stage, hits: c.hits, blocked: builtIn ? `built-in: ${builtIn}` : null, text: sc.text, pii: sc.counts, secrets: sc.secrets, injection: sc.injection.score };
}, { perm: 'read' });

// ---- security policy ----
R('GET', '/api/security', () => security(), { perm: 'read' });
R('PUT', '/api/security', ({ s, body }) => { const v = updateSecurity(body || {}); audit(s.email, 'security.update', '', v); return v; }, { perm: '*' });
R('GET', '/api/policy', () => ({ policy: setting('policy', {}), profiles: PROFILES, defaultAgentModel: setting('defaultAgentModel', ''), publicUrl: PUBLIC_URL }), { perm: 'read' });
R('PUT', '/api/policy', ({ s, body }) => {
  const p = { ...setting('policy', {}), ...pick(body.policy || {}, ['routing', 'piiOnlyZeroRetention', 'allowedRegions', 'cacheTtlSec', 'timeoutSec', 'maxParallelJobs', 'minRiskToFix', 'openPRs', 'mcpAutoApproveClean', 'mcpRequireHttps']) };
  if (p.timeoutSec !== undefined) p.timeoutSec = Math.min(1800, Math.max(10, Math.round(+p.timeoutSec) || 120));
  setSetting('policy', p); if (body.defaultAgentModel !== undefined) setSetting('defaultAgentModel', String(body.defaultAgentModel));
  audit(s.email, 'policy.update', '', p); return { ok: true };
}, { perm: '*' });
R('POST', '/api/playground', async ({ s, body }) => {
  const k = { id: 'console:' + s.email, models: '[]', budget: 0, spent: 0, rpm: 30, tpm: 200000, profile: body.profile || 'strict' };
  return complete(k, { model: body.model, messages: body.messages, temperature: body.temperature ?? 0.2, max_tokens: 1024 });
}, { perm: 'gateway' });

// ---- MCP ----
R('GET', '/api/mcp', () => all('SELECT id,name,url,enabled,status,last_sync,created FROM mcp_servers ORDER BY name').map((m) => ({ ...m, tools: all('SELECT name,description,status,flags,hash,pinned_hash FROM mcp_tools WHERE server_id=? ORDER BY status, name', m.id).map((t) => ({ ...t, flags: parse(t.flags, []) })) })), { perm: 'read' });
R('POST', '/api/mcp', async ({ s, body }) => { const sid = await MCP.addServer(s.email, body); let sync = null; try { sync = await MCP.syncServer(sid, s.email); } catch (e) { sync = { error: e.message }; } return { id: sid, sync }; }, { perm: 'mcp' });
R('POST', '/api/mcp/:id/sync', ({ s, p }) => MCP.syncServer(p.id, s.email), { perm: 'mcp' });
R('POST', '/api/mcp/:id/tool', ({ s, p, body }) => { MCP.setToolStatus(s.email, p.id, body.name, body.status); return { ok: true }; }, { perm: 'mcp' });
R('DELETE', '/api/mcp/:id', ({ s, p }) => { run('DELETE FROM mcp_servers WHERE id=?', p.id); audit(s.email, 'mcp.server_delete', p.id); return { ok: true }; }, { perm: 'mcp' });

// ---- skills & agents ----
R('GET', '/api/skills', () => all('SELECT * FROM skills ORDER BY name'), { perm: 'read' });
R('POST', '/api/skills', ({ s, body }) => {
  if (!/^[a-z0-9][a-z0-9-]{1,60}$/.test(body.name || '')) throw A.httpErr(400, 'Skill name: lowercase-kebab-case');
  const ex = get('SELECT * FROM skills WHERE name=?', body.name);
  if (ex) run('UPDATE skills SET description=?, body=?, version=version+1, hash=? WHERE id=?', body.description || '', body.body || '', sha256(body.body || ''), ex.id);
  else run('INSERT INTO skills(id,name,description,body,hash,created) VALUES(?,?,?,?,?,?)', id('sk_'), body.name, body.description || '', body.body || '', sha256(body.body || ''), now());
  audit(s.email, ex ? 'skill.update' : 'skill.create', body.name); return { ok: true };
}, { perm: 'agents' });
R('DELETE', '/api/skills/:id', ({ s, p }) => { run('DELETE FROM skills WHERE id=?', p.id); audit(s.email, 'skill.delete', p.id); return { ok: true }; }, { perm: 'agents' });
R('GET', '/api/agents', () => all('SELECT * FROM agents ORDER BY builtin DESC, name').map((a) => ({ ...a, skills: parse(a.skills, []), tools: parse(a.tools, []) })), { perm: 'read' });
R('POST', '/api/agents', ({ s, body }) => {
  const ex = body.id && get('SELECT * FROM agents WHERE id=?', body.id);
  const v = { name: String(body.name || '').slice(0, 40), description: body.description || '', model: body.model || '', system: body.system || '', skills: JSON.stringify(strArr(body.skills)), tools: JSON.stringify(strArr(body.tools)), max_steps: Math.min(+body.max_steps || 8, 40), budget: +body.budget || 1, enabled: body.enabled === false ? 0 : 1 };
  if (!v.name) throw A.httpErr(400, 'Name required');
  if (ex) run('UPDATE agents SET name=?, description=?, model=?, system=?, skills=?, tools=?, max_steps=?, budget=?, enabled=? WHERE id=?', ...Object.values(v), ex.id);
  else run('INSERT INTO agents(id,name,description,model,system,skills,tools,max_steps,budget,enabled,role,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', id('ag_'), ...Object.values(v), 'custom', now());
  audit(s.email, ex ? 'agent.update' : 'agent.create', v.name, { model: v.model, tools: v.tools }); return { ok: true };
}, { perm: 'agents' });
R('POST', '/api/agents/:id/run', ({ s, p, body }) => runAgent(s.email, p.id, String(body.input || '').slice(0, 20000)), { perm: 'agents' });
R('GET', '/api/runs', () => all('SELECT r.*, a.name agent FROM agent_runs r LEFT JOIN agents a ON a.id=r.agent_id ORDER BY started DESC LIMIT 50').map(openRun), { perm: 'read' });
R('POST', '/api/runs/:id/stop', ({ s, p }) => { stopRun(s.email, p.id); return { ok: true }; }, { perm: 'agents' });
R('POST', '/api/killswitch', ({ s, body }) => { setKill(s.email, !!body.on); return { on: killed() }; }, { perm: 'approve' });

// ---- repos, forge, jobs ----
const repoOut = (r) => ({ ...pick(r, ['id', 'name', 'forge', 'url', 'api_base', 'project', 'default_branch', 'test_cmd', 'install_cmd', 'created']), has_token: !!r.token_sealed,
  last: (() => { const j = get('SELECT id,status,stage,updated,summary FROM jobs WHERE repo_id=? ORDER BY created DESC LIMIT 1', r.id); return j ? { ...j, summary: parse(j.summary, {}) } : null; })() });
R('GET', '/api/repos', () => all('SELECT * FROM repos ORDER BY name').map(repoOut), { perm: 'read' });
R('POST', '/api/forge/discover', async ({ body }) => {
  if (!['github', 'gitlab'].includes(body.forge) || !body.token) throw A.httpErr(400, 'forge and token required');
  return { user: await whoami(body.forge, body.api_base, body.token), repos: await listRepos(body.forge, body.api_base, body.token) };
}, { perm: 'harness' });
R('POST', '/api/repos', ({ s, body }) => {
  const items = Array.isArray(body.repos) ? body.repos : [body];
  const ids = tx(() => items.map((it) => {
    let forge = body.forge || it.forge, project = it.project, url = it.url;
    if (!url) throw A.httpErr(400, 'url required');
    if ((it.test_cmd || it.install_cmd) && !A.can(s.role, '*')) throw A.httpErr(403, 'Only admins can set custom install or test commands (they run on GuardianAngel infrastructure)');
    if (forge === 'local') url = localRepoPath(url);
    else { try { const pr = parseRepoUrl(url); forge ||= pr.forge; project ||= pr.project; if (!/^https:/.test(url)) throw 0; } catch { throw A.httpErr(400, `Invalid https repository URL: ${url}`); } }
    const ex = get('SELECT id FROM repos WHERE url=?', url); if (ex) return ex.id;
    const rid = id('repo_');
    run('INSERT INTO repos(id,name,forge,url,api_base,project,default_branch,test_cmd,install_cmd,created) VALUES(?,?,?,?,?,?,?,?,?,?)', rid, it.name || project || url, forge, url, body.api_base || it.api_base || null, project || null, it.default_branch || 'main', it.test_cmd || null, it.install_cmd || null, now());
    const tok = body.token || it.token; if (tok) run('UPDATE repos SET token_sealed=? WHERE id=?', seal(tok, 'repo:' + rid), rid);
    return rid;
  }));
  audit(s.email, 'repo.import', '', { count: ids.length });
  if (body.protectNow) for (const r of ids) enqueue(s.email, r, { mode: body.mode || 'fix', trigger: 'import' });
  return { ids };
}, { perm: 'harness' });
R('PUT', '/api/repos/:id', ({ s, p, body }) => { const v = pick(body, ['test_cmd', 'install_cmd', 'default_branch']); if ((v.test_cmd !== undefined || v.install_cmd !== undefined) && !A.can(s.role, '*')) throw A.httpErr(403, 'Only admins can set custom install or test commands (they run on GuardianAngel infrastructure)'); for (const [k, val] of Object.entries(v)) run(`UPDATE repos SET ${{ test_cmd: 'test_cmd', install_cmd: 'install_cmd', default_branch: 'default_branch' }[k]}=? WHERE id=?`, val || null, p.id); if (body.token) run('UPDATE repos SET token_sealed=? WHERE id=?', seal(body.token, 'repo:' + p.id), p.id); audit(s.email, 'repo.update', p.id, v); return { ok: true }; }, { perm: 'harness' });
R('DELETE', '/api/repos/:id', ({ s, p }) => { run('DELETE FROM repos WHERE id=?', p.id); fs.rmSync(path.join(workDir(), p.id.replace(/[^\w-]/g, '')), { recursive: true, force: true }); audit(s.email, 'repo.delete', p.id); return { ok: true }; }, { perm: 'harness' });
R('POST', '/api/repos/:id/protect', ({ s, p, body }) => { if (killed()) throw A.httpErr(423, 'Kill switch is ON'); return { job: enqueue(s.email, p.id, { mode: body.mode === 'scan' ? 'scan' : 'fix' }) }; }, { perm: 'harness' });
R('POST', '/api/repos/protect-all', ({ s, body }) => { if (killed()) throw A.httpErr(423, 'Kill switch is ON'); return { jobs: all('SELECT id FROM repos').map((r) => enqueue(s.email, r.id, { mode: body.mode === 'scan' ? 'scan' : 'fix' })) }; }, { perm: 'harness' });
R('POST', '/api/repos/:id/webhook', async ({ s, p }) => {
  const r = get('SELECT * FROM repos WHERE id=?', p.id); if (!r?.token_sealed) throw A.httpErr(400, 'Repository needs a token');
  if (/localhost|127\.0\.0\.1/.test(PUBLIC_URL)) throw A.httpErr(400, 'Set GA_PUBLIC_URL to an address GitHub/GitLab can reach first');
  const hid = await installWebhook(r, open(r.token_sealed, 'repo:' + r.id), PUBLIC_URL, open(setting('webhook_secret'), 'webhook')); // nosemgrep: node_secret — settings key name; the value is stored sealed
  audit(s.email, 'repo.webhook_installed', r.name, { hook: hid }); return { ok: true, hook: hid };
}, { perm: 'harness' });
R('GET', '/api/jobs', () => all('SELECT j.id,j.repo_id,j.status,j.stage,j.created,j.updated,j.summary,r.name repo FROM jobs j JOIN repos r ON r.id=j.repo_id ORDER BY j.created DESC LIMIT 100').map((j) => ({ ...j, summary: parse(j.summary, {}) })), { perm: 'read' });
R('GET', '/api/jobs/:id', ({ p }) => {
  const j = get('SELECT j.*, r.name repo, r.forge FROM jobs j JOIN repos r ON r.id=j.repo_id WHERE j.id=?', p.id); if (!j) throw A.httpErr(404, 'Not found');
  return { ...j, report: undefined, summary: parse(j.summary, {}), signed: !!j.report_sig, findings: all('SELECT * FROM findings WHERE job_id=? ORDER BY risk DESC', p.id).map((f) => ({ ...f, fix: parse(f.fix, null) })), events: all('SELECT ts,agent,level,msg FROM events WHERE job_id=? ORDER BY id', p.id) };
}, { perm: 'read' });
R('GET', '/api/jobs/:id/patch', ({ p, res }) => { const f = path.join(DATA, 'patches', p.id.replace(/[^\w-]/g, '') + '.diff'); if (!fs.existsSync(f)) throw A.httpErr(404, 'No patch'); send(res, 200, fs.readFileSync(f), { 'content-type': 'text/x-diff', 'content-disposition': `attachment; filename="${p.id}.diff"` }); }, { perm: 'read' });
R('GET', '/api/jobs/:id/report', ({ p }) => { const j = get('SELECT report, report_sig FROM jobs WHERE id=?', p.id); if (!j?.report) throw A.httpErr(404, 'No report'); return { report: JSON.parse(j.report), signature: { alg: 'ML-DSA-65', over: 'sha256(report)', sig: j.report_sig, publicKey: publicKeys().mldsa65, valid: verify(sha256(j.report), j.report_sig) } }; }, { perm: 'read' });

// ---- backup (admin) ----
R('GET', '/api/backup', ({ s, res }) => {
  const tmp = path.join(os.tmpdir(), `ga-backup-${Date.now()}.db`); backupTo(tmp);
  const bundle = { format: 'guardianangel-backup/1', created: new Date().toISOString(), note: 'Secrets inside are sealed (ML-KEM-768+X25519). Restoring needs this file AND one of its key slots: the recovery code, an admin passphrase, the same cloud KMS key, or the same GA_MASTER_SECRET. The auto-unlock key is deliberately NOT in backups.', keys: JSON.parse(KS.storeJson()), db: fs.readFileSync(tmp).toString('base64') };
  fs.rmSync(tmp, { force: true }); audit(s.email, 'backup.download');
  send(res, 200, JSON.stringify(bundle), { 'content-type': 'application/json', 'content-disposition': `attachment; filename="guardianangel-backup-${new Date().toISOString().slice(0, 10)}.json"` });
}, { perm: '*' });

// ---- audit, users, crypto ----
R('GET', '/api/audit', ({ q }) => all('SELECT id,ts,actor,action,target,detail,hash FROM audit ORDER BY id DESC LIMIT ?', Math.min(+q.limit || 200, 1000)), { perm: 'read' });
R('GET', '/api/audit/verify', () => verifyAudit(), { perm: 'read' });
R('GET', '/api/users', () => A.listUsers().map((u) => ({ ...roll('user', u), models: parse(u.models, []), locked: u.locked_until > now() })), { perm: '*' });
R('POST', '/api/users', ({ s, body }) => ({ id: A.createUser(s.email, body) }), { perm: '*' });
R('PUT', '/api/users/:id', ({ s, p, body }) => { A.updateUser(s.email, s.user_id, p.id, body); return { ok: true }; }, { perm: '*' });
R('DELETE', '/api/users/:id', ({ s, p }) => A.deleteUser(s.email, s.user_id, p.id), { perm: '*' });
R('POST', '/api/users/:id/password', ({ s, p, body }) => { A.setUserPassword(s.email, p.id, body.password); return { ok: true }; }, { perm: '*' });
R('POST', '/api/users/:id/reset-mfa', ({ s, p }) => { A.resetUserMfa(s.email, p.id); return { ok: true }; }, { perm: '*' });
R('POST', '/api/users/:id/approve', ({ s, p }) => { ACC.approveUser(s.email, p.id, PUBLIC_URL); return { ok: true }; }, { perm: '*' });
R('POST', '/api/users/:id/reject', ({ s, p }) => { ACC.rejectUser(s.email, p.id); return { ok: true }; }, { perm: '*' });
R('POST', '/api/users/:id/unlock', ({ s, p }) => { A.unlockUser(s.email, p.id); return { ok: true }; }, { perm: '*' });
R('GET', '/api/budget-periods', () => BUDGET_PERIODS, { perm: 'read' });
// ---- personal information: access requests and retention (PIPEDA / Quebec Law 25) ----
const exportReply = (res, data, who) => send(res, 200, JSON.stringify(data, null, 2), { 'content-type': 'application/json', 'content-disposition': `attachment; filename="guardianangel-personal-data-${who.replace(/[^\w.@-]/g, '_')}.json"` });
R('GET', '/api/me/export', ({ s, res }) => { const d = PRIVACY.exportUser(s.user_id); audit(s.email, 'privacy.export', s.email, { self: true }); exportReply(res, d, s.email); }, { auth: 'session' });
R('GET', '/api/users/:id/export', ({ s, p, res }) => { const d = PRIVACY.exportUser(p.id); audit(s.email, 'privacy.export', d.account.email); exportReply(res, d, d.account.email); }, { perm: '*' });
R('POST', '/api/privacy/purge', ({ s }) => ({ removed: PRIVACY.purgeExpired(s.email), retentionDays: security().retentionDays }), { perm: '*' });
R('GET', '/api/pqc', () => ({ ...publicKeys(), envelope: 'ML-KEM-768 + X25519 → HKDF-SHA-256 → AES-256-GCM', signatures: 'ML-DSA-65 over SHA-256 hash chain' }), { perm: 'read' });

// ---------------- SSE ----------------
const streams = new Set();
onJobEvent((e) => { for (const s of streams) s.write(`event: job\ndata: ${JSON.stringify(e)}\n\n`); });
onRunEvent((e) => { for (const s of streams) s.write(`event: run\ndata: ${JSON.stringify(e)}\n\n`); });
setInterval(() => { for (const s of streams) s.write(': ping\n\n'); }, 25000).unref();

// ---------------- gateway endpoints ----------------
async function gateway(req, res, url) {
  const k = A.vkeyFrom(req);
  if (!k) return send(res, 401, { error: { message: 'Missing or invalid GuardianAngel key (Bearer sk-ga-…)', type: 'invalid_api_key' } });
  const p = url.pathname.replace(/^\/v1/, '');
  try {
    if (req.method === 'GET' && p === '/models') return send(res, 200, { object: 'list', data: listAliases(k).map((a) => ({ id: a, object: 'model', owned_by: 'guardianangel' })) });
    const body = json(await readBody(req, 10 * 1024 * 1024));
    if (req.method === 'POST' && p === '/chat/completions') {
      if (body.stream) {
        let started = false;
        const r = await complete(k, body, { onStream: (c) => { if (!started) { res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' }); started = true; } res.write(`data: ${JSON.stringify(c)}\n\n`); } });
        if (!started) res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'text/event-stream' });
        if (body.stream_options?.include_usage) res.write(`data: ${JSON.stringify({ object: 'chat.completion.chunk', model: body.model, choices: [], usage: r.usage })}\n\n`);
        res.end('data: [DONE]\n\n'); return;
      }
      return send(res, 200, await complete(k, body));
    }
    if (req.method === 'POST' && p === '/embeddings') return send(res, 200, await embed(k, body));
    return send(res, 404, { error: { message: 'Not found' } });
  } catch (e) {
    if (res.headersSent) { res.write(`data: ${JSON.stringify({ error: { message: e.message } })}\n\n`); return res.end(); }
    return send(res, e.status || 500, { error: { message: e.status ? e.message : 'Internal error', type: e.code || 'gateway_error' } });
  }
}

async function webhook(req, res, forge) {
  const raw = await readBody(req, 5 * 1024 * 1024);
  const secret = open(setting('webhook_secret'), 'webhook'); // nosemgrep: node_secret — settings key name; the value is stored sealed
  const ok = forge === 'github' ? verifyGithubSig(raw, req.headers['x-hub-signature-256'], secret) : verifyGitlabToken(req.headers['x-gitlab-token'], secret);
  if (!ok) { audit('webhook', 'webhook.bad_signature', forge, { ip: ipOf(req) }); return send(res, 401, { error: 'bad signature' }); }
  const e = json(raw);
  const project = forge === 'github' ? e.repository?.full_name : e.project?.path_with_namespace;
  const ref = e.ref || ''; const repo = project && get('SELECT * FROM repos WHERE forge=? AND project=?', forge, project);
  if (!repo) return send(res, 202, { ignored: 'unknown repository' });
  const isPushToDefault = ref === `refs/heads/${repo.default_branch}`;
  const isPR = !!(e.pull_request || e.object_attributes?.action);
  if (String(e.head_commit?.author?.name || e.user_name || '').includes('GuardianAngel')) return send(res, 202, { ignored: 'own commit' });
  if (!isPushToDefault && !isPR) return send(res, 202, { ignored: 'not default branch' });
  if (killed()) return send(res, 202, { ignored: 'kill switch on' });
  const job = enqueue('webhook:' + forge, repo.id, { mode: isPR ? 'scan' : 'fix', trigger: isPR ? 'pull-request' : 'push' });
  return send(res, 202, { job });
}

// ---------------- static ----------------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.webmanifest': 'application/manifest+json', '.woff2': 'font/woff2' };
function serveStatic(req, res, url) {
  const pub = path.join(ROOT, 'public');
  let f; try { f = path.normalize(path.join(pub, decodeURIComponent(url.pathname))); } catch { return send(res, 400, 'Bad path'); }
  if (!f.startsWith(pub) || path.basename(f).startsWith('_')) return send(res, 404, 'Not found');
  if (fs.existsSync(f) && fs.statSync(f).isDirectory()) f = path.join(f, 'index.html');
  else if (!fs.existsSync(f) && fs.existsSync(f + '.html')) f += '.html';
  let status = 200;
  if (!fs.existsSync(f)) { f = path.join(pub, '404.html'); status = 404; }
  res.writeHead(status, { ...SEC_HEADERS, 'content-type': MIME[path.extname(f)] || 'application/octet-stream', 'cache-control': f.endsWith('.html') ? 'no-store' : 'public, max-age=3600' });
  fs.createReadStream(f).pipe(res);
}

// Internal hooks for the Cloudflare Durable Object (never reachable from the internet: the Worker drops /_ga/*,
// and every call must carry the per-instance GA_INTERNAL_TOKEN).
function internal(req, res, url) {
  const tok = process.env.GA_INTERNAL_TOKEN;
  if (!tok || !safeEqual(req.headers['x-ga-internal'] || '', tok)) return send(res, 404, { error: 'Not found' });
  // Durable backup/restore used by the Cloudflare Worker (R2). Streams with Content-Length so R2 can store it.
  if (url.pathname === '/_ga/export/db' && req.method === 'GET') {
    if (url.searchParams.get('ifChanged') === '1' && writeCount() === lastExportWrites) { res.writeHead(204); return res.end(); }
    const tmp = path.join(os.tmpdir(), `ga-export-${Date.now()}.db`); backupTo(tmp); lastExportWrites = writeCount();
    const size = fs.statSync(tmp).size;
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': size });
    return fs.createReadStream(tmp).on('close', () => fs.rmSync(tmp, { force: true })).pipe(res);
  }
  if (url.pathname === '/_ga/export/keys' && req.method === 'GET') return send(res, 200, fs.readFileSync(path.join(DATA, 'keys.sealed.json'), 'utf8'), { 'content-type': 'application/json' });
  if (url.pathname === '/_ga/import' && req.method === 'PUT') return importState(req, res);
  return send(res, 404, { error: 'Not found' });
}
let lastExportWrites = -1;
async function importState(req, res) {
  // Body: 4-byte big-endian keys length, keys JSON, then the SQLite file. Applied only before any user traffic.
  const buf = await readBody(req, 2 * 1024 * 1024 * 1024);
  const kl = buf.readUInt32BE(0); const keys = buf.subarray(4, 4 + kl); const dbBytes = buf.subarray(4 + kl);
  const keyFile = path.join(DATA, 'keys.sealed.json');
  const prevKeys = fs.readFileSync(keyFile);
  fs.writeFileSync(keyFile, keys, { mode: 0o600 });
  let ok = false, why = '';
  try { ok = (await KS.initVault({ dataDir: DATA, keyringDir: KEYRING, masterSecret })).unlocked; } catch (e) { why = e.message; }
  if (!ok) { fs.writeFileSync(keyFile, prevKeys, { mode: 0o600 }); await KS.initVault({ dataDir: DATA, keyringDir: KEYRING, masterSecret }); return send(res, 409, { error: 'Backup keys do not open with any key slot available here (GA_MASTER_SECRET or cloud KMS). ' + why }); }
  closeDb();
  for (const f of ['guardianangel.db-wal', 'guardianangel.db-shm']) fs.rmSync(path.join(DATA, f), { force: true });
  fs.writeFileSync(path.join(DATA, 'guardianangel.db'), dbBytes);
  openDb(DATA); seedCrew(); lastExportWrites = writeCount();
  console.log(`Restored state from durable backup (${dbBytes.length} bytes)`);
  return send(res, 200, { ok: true, bytes: dbBytes.length });
}

// ---------------- dispatcher ----------------
const server = http.createServer(async (req, res) => {
  const host = String(req.headers.host || '').toLowerCase();
  if (!ALLOWED_HOSTS.has(host) && !ALLOWED_HOSTS.has('*')) return send(res, 421, 'Misdirected request: unknown Host header'); // DNS-rebinding / host-header defence
  const url = new URL(req.url, 'http://x'); // nosemgrep: regex_dos, express_open_redirect2 — URL parsing only; redirects below use the fixed public origin
  // Behind a trusted proxy that saw plain HTTP (e.g. Cloudflare without "Always Use HTTPS"): send the client to HTTPS
  // before anything — sessions, keys or prompts — can travel unencrypted. 308 keeps the method and body.
  if (process.env.GA_TRUST_PROXY && process.env.GA_TRUST_PROXY !== '0' && PUBLIC_URL.startsWith('https:') && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'http') {
    // Target origin is the configured public URL, never the request's Host header; only path and query are kept.
    res.writeHead(308, { location: PUBLIC_ORIGIN + url.pathname + url.search, 'cache-control': 'no-store' }); // nosemgrep: express_open_redirect2 — fixed origin from GA_PUBLIC_URL
    return res.end();
  }
  try {
    if (url.pathname.startsWith('/_ga/')) return internal(req, res, url);
    // Locked keystore: serve only the pages, health and the unlock endpoints — nothing that needs keys or data.
    if (!READY && url.pathname !== '/health' && url.pathname !== '/api/vault/state' && url.pathname !== '/api/vault/unlock') {
      if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/v1/') || url.pathname === '/mcp' || url.pathname.startsWith('/hooks/') || url.pathname === '/chat/completions') return send(res, 503, { error: 'GuardianAngel is locked. An admin must unlock it with a passphrase or the recovery code.', code: 'locked' });
    }
    if ((url.pathname.startsWith('/v1/') || url.pathname === '/chat/completions' || url.pathname === '/mcp') && !gatewayIpAllowed(ipOf(req))) {
      return send(res, 403, { error: { message: 'This address is not on the gateway IP allow-list', type: 'ip_not_allowed' } });
    }
    if (url.pathname.startsWith('/v1/') || url.pathname === '/chat/completions') return await gateway(req, res, url);
    if (url.pathname === '/mcp') {
      const k = A.vkeyFrom(req); if (!k) return send(res, 401, { error: 'invalid key' });
      if (req.method !== 'POST') return send(res, 405, { error: 'POST only (Streamable HTTP, JSON responses)' });
      const msg = json(await readBody(req, 2 * 1024 * 1024));
      const out = Array.isArray(msg) ? (await Promise.all(msg.map((m) => MCP.handleMcpRpc(k, m)))).filter(Boolean) : await MCP.handleMcpRpc(k, msg);
      return out ? send(res, 200, out) : send(res, 202, '');
    }
    if (url.pathname === '/hooks/github' && req.method === 'POST') return await webhook(req, res, 'github');
    if (url.pathname === '/hooks/gitlab' && req.method === 'POST') return await webhook(req, res, 'gitlab');
    if (url.pathname === '/api/stream') {
      const s = A.sessionFrom(req); if (!s || !s.mfa_ok) return send(res, 401, { error: 'login required' });
      res.writeHead(200, { ...SEC_HEADERS, 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
      res.write(': connected\n\n'); streams.add(res); req.on('close', () => streams.delete(res)); return;
    }
    if (!url.pathname.startsWith('/api/') && url.pathname !== '/health') return serveStatic(req, res, url);
    const route = routes.find((r) => r.method === req.method && r.re.test(url.pathname));
    if (!route) return send(res, 404, { error: 'Not found' });
    const ctx = { req, res, p: route.re.exec(url.pathname).groups || {}, q: Object.fromEntries(url.searchParams) };
    if (route.opt.auth !== 'none') {
      const s = A.sessionFrom(req); if (!s) return send(res, 401, { error: 'login required' });
      if (!s.mfa_ok && !route.opt.allowNoMfa) return send(res, 401, { error: 'mfa required' });
      if (A.needsMfaEnrollment(s) && !route.opt.allowNoMfa) return send(res, 403, { error: s.role === 'admin' ? 'Admins must enrol MFA first' : 'The security policy requires MFA — enrol first', code: 'mfa_enroll' });
      if (req.method !== 'GET' && !route.opt.noCsrf && req.headers['x-csrf-token'] !== s.csrf) return send(res, 403, { error: 'CSRF check failed' });
      if (route.opt.perm && !A.can(s.role, route.opt.perm)) return send(res, 403, { error: 'Your role cannot do this' });
      ctx.s = s;
    } else if (req.method !== 'GET' && !String(req.headers['content-type'] || '').includes('application/json')) return send(res, 415, { error: 'JSON only' });
    if (req.method !== 'GET') ctx.body = json(await readBody(req, 1024 * 1024));
    const out = await route.handler(ctx);
    if (out !== undefined && !res.headersSent) send(res, 200, out);
  } catch (e) {
    if (!e.status) console.error(e);
    send(res, e.status || 500, { error: e.status ? e.message : 'Internal error' });
  }
});
server.headersTimeout = 30000; server.requestTimeout = 0; server.keepAliveTimeout = 65000;
server.listen(PORT, HOST, () => console.log(`GuardianAngel listening on ${HOST}:${PORT} · public URL ${PUBLIC_URL} · data ${DATA}`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => {
  console.log(`${sig}: shutting down gracefully`);
  for (const s of streams) s.end();
  server.close(() => { closeDb(); process.exit(0); });
  setTimeout(() => { closeDb(); process.exit(0); }, 8000).unref();
});
export default server;
