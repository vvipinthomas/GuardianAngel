// Multi-tenant (silo) isolation tests for the Cloudflare Worker. Runs the real cloudflare/worker.js and both Durable
// Object classes against in-memory fakes of the Workers runtime (SQLite storage, container, R2). No network.
//   node test/tenancy.mjs
import * as mod from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import assert from 'node:assert/strict';

// Map the Workers-only module to a stub. registerHooks (Node 22.15+) is synchronous; older Node uses register.
const STUB = 'data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }';
if (mod.registerHooks) mod.registerHooks({ resolve: (s, c, next) => (s === 'cloudflare:workers' ? { url: STUB, shortCircuit: true } : next(s, c)) });
else mod.register('data:text/javascript,' + encodeURIComponent(`export async function resolve(s, c, next) { return s === 'cloudflare:workers' ? { url: ${JSON.stringify(STUB)}, shortCircuit: true } : next(s, c); }`));

const T = await import('../cloudflare/tenancy.js');
const { default: worker, GuardianAngel, GuardianAngelControl } = await import('../cloudflare/worker.js');

let pass = 0, fail = 0;
async function check(name, fn) {
  try { await fn(); pass++; console.log('  ok  ', name); }
  catch (e) { fail++; console.log('  FAIL', name, '\n       ', e.message); }
}

// ---------------- fakes ----------------
function sqlStorage() {
  const db = new DatabaseSync(':memory:');
  return { exec(q, ...p) { if (!p.length && /;\s*\S/.test(q.trim().replace(/;$/, ''))) { db.exec(q); return { toArray: () => [] }; } const rows = db.prepare(q).all(...p); return { toArray: () => rows.map((r) => ({ ...r })) }; } };
}
function kv() {
  const m = new Map(); let alarm = null;
  return { sql: sqlStorage(), get: async (k) => m.get(k), put: async (k, v) => void m.set(k, v), delete: async (k) => m.delete(k), deleteAll: async () => m.clear(), getAlarm: async () => alarm, setAlarm: async (t) => void (alarm = t), deleteAlarm: async () => void (alarm = null), _m: m };
}
function r2() {
  const m = new Map();
  return {
    _m: m,
    async get(k) { if (!m.has(k)) return null; const v = m.get(k); return { arrayBuffer: async () => v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength), text: async () => new TextDecoder().decode(v), uploaded: new Date() }; },
    async put(k, v) { m.set(k, typeof v === 'string' ? new TextEncoder().encode(v) : new Uint8Array(v)); },
    async delete(k) { for (const x of [].concat(k)) m.delete(x); },
    async list({ prefix = '' } = {}) { return { objects: [...m.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })), truncated: false }; },
  };
}
const containers = new Map(); // DO name -> fake container
function container(name) {
  const c = {
    running: false, started: null, imported: null, destroyed: false, dbv: 0, exported: -1,
    images: { base: 'img' },
    start(o) { c.running = true; c.started = o; },
    monitor: () => new Promise(() => {}),
    async destroy() { c.running = false; c.destroyed = true; },
    getTcpPort: () => ({
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === '/health') return new Response('ok');
        const internal = req.headers.get('x-ga-internal') === c.started?.env.GA_INTERNAL_TOKEN;
        if (u.pathname.startsWith('/_ga/') && !internal) return new Response('nope', { status: 404 });
        if (u.pathname === '/_ga/export/db') { if (c.exported === c.dbv) return new Response(null, { status: 204 }); c.exported = c.dbv; return new Response(`db-of-${name}-v${c.dbv}`); }
        if (u.pathname === '/_ga/export/keys') return new Response(JSON.stringify({ sealedFor: name, master: c.started.env.GA_MASTER_SECRET.slice(0, 6) }));
        if (u.pathname === '/_ga/import') { c.imported = new Uint8Array(await req.arrayBuffer()); return new Response('ok'); }
        c.dbv++;
        return Response.json({ served: name, path: u.pathname, headers: Object.fromEntries(req.headers) });
      },
    }),
  };
  return c;
}
function namespace(Cls, env) {
  const inst = new Map();
  return { _inst: inst, getByName(name) {
    if (!inst.has(name)) { const c = container(name); containers.set(name, c); inst.set(name, new Cls({ id: { name }, storage: kv(), container: c, waitUntil() {} }, env)); }
    return inst.get(name);
  } };
}
const ROOT = 'root-secret-' + 'x'.repeat(40), PTOK = 'platform-token-' + 'y'.repeat(40);
function makeEnv(vars = {}) {
  const env = { GA_MASTER_SECRET: ROOT, GA_BOOTSTRAP_TOKEN: 'single-bootstrap', GA_PLATFORM_TOKEN: PTOK, GA_TENANT_DOMAIN: 'ga.example.com', GA_INSTANCE: 'standard-2', BACKUPS: r2(), ASSETS: { fetch: async () => new Response('asset') }, ...vars };
  env.GA = namespace(GuardianAngel, env); env.CONTROL = namespace(GuardianAngelControl, env);
  return env;
}
const req = (url, init = {}) => new Request(url, init);
const op = (env, method, path, body) => worker.fetch(req('https://ga.example.com/platform/api' + path, { method, headers: { authorization: 'Bearer ' + PTOK, 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.7' }, body: body && JSON.stringify(body) }), env);

console.log('\nTenant routing and keys');
await check('host routing', () => {
  const e = { GA_TENANT_DOMAIN: 'ga.example.com' };
  assert.deepEqual(T.route('x.workers.dev', {}), { kind: 'single' });
  assert.deepEqual(T.route('ga.example.com', e), { kind: 'platform' });
  assert.deepEqual(T.route('acme.ga.example.com', e), { kind: 'tenant', slug: 'acme' });
  assert.deepEqual(T.route('ACME.GA.EXAMPLE.COM.', e), { kind: 'tenant', slug: 'acme' });
  for (const h of ['a.b.ga.example.com', 'www.ga.example.com', 'evilga.example.com', 'acme.ga.example.com.evil.net', 'x.workers.dev', 'ab.ga.example.com', '-x.ga.example.com']) assert.equal(T.route(h, e).kind, 'unknown', h);
});
await check('slug rules', () => {
  for (const s of ['acme', 'acme-corp', 'a1b']) assert.ok(T.slugOk(s), s);
  for (const s of ['ab', 'Acme', '1acme', 'acme-', 'a--b', 'admin', 'www', 'a'.repeat(33), 'acme.corp', '']) assert.ok(!T.slugOk(s), s);
});
await check('per-tenant secrets are distinct, deterministic and never the root', async () => {
  const a = await T.tenantSecrets(ROOT, 'acme', 'id1'), a2 = await T.tenantSecrets(ROOT, 'acme', 'id1');
  const b = await T.tenantSecrets(ROOT, 'beta', 'id2'), reborn = await T.tenantSecrets(ROOT, 'acme', 'id3');
  assert.deepEqual(a, a2);
  assert.notEqual(a.master, b.master); assert.notEqual(a.master, reborn.master); assert.notEqual(a.master, a.bootstrap);
  assert.ok(!a.master.includes(ROOT) && a.master.length >= 43);
  await assert.rejects(T.tenantSecrets('short', 'acme', 'id'));
});
await check('constant-time compare', async () => {
  assert.ok(await T.safeEqual('abc', 'abc')); assert.ok(!(await T.safeEqual('abc', 'abd'))); assert.ok(!(await T.safeEqual('', '')));
});
await check('Cloudflare Access JWT verification', async () => {
  const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1' };
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const mk = async (claims, kid = 'k1') => { const h = b({ alg: 'RS256', kid }) + '.' + b(claims); return h + '.' + Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, new TextEncoder().encode(h))).toString('base64url'); };
  const o = { certs: { keys: [jwk] }, aud: 'AUD', issuer: 'https://team.cloudflareaccess.com' }, exp = Math.floor(Date.now() / 1000) + 600;
  assert.ok(await T.verifyAccessJwt(await mk({ aud: ['AUD'], iss: o.issuer, exp }), o));
  assert.ok(!(await T.verifyAccessJwt(await mk({ aud: ['OTHER'], iss: o.issuer, exp }), o)), 'wrong audience');
  assert.ok(!(await T.verifyAccessJwt(await mk({ aud: ['AUD'], iss: o.issuer, exp: exp - 1200 }), o)), 'expired');
  assert.ok(!(await T.verifyAccessJwt(await mk({ aud: ['AUD'], iss: 'https://evil', exp }), o)), 'issuer');
  assert.ok(!(await T.verifyAccessJwt(await mk({ aud: ['AUD'], iss: o.issuer, exp }, 'k2'), o)), 'unknown key');
  const t = await mk({ aud: ['AUD'], iss: o.issuer, exp }); const [h, , s] = t.split('.');
  assert.ok(!(await T.verifyAccessJwt(h + '.' + b({ aud: ['AUD'], iss: o.issuer, exp: exp + 9999 }) + '.' + s, o)), 'tampered claims');
});

console.log('\nOperator API');
const env = makeEnv();
await check('disabled without a platform token', async () => {
  const r = await worker.fetch(req('https://ga.example.com/platform/api/tenants', { headers: { authorization: 'Bearer ' + PTOK } }), makeEnv({ GA_PLATFORM_TOKEN: '' }));
  assert.equal(r.status, 404);
});
await check('rejects a wrong token', async () => {
  const r = await worker.fetch(req('https://ga.example.com/platform/api/tenants', { headers: { authorization: 'Bearer nope', 'cf-connecting-ip': '203.0.113.9' } }), env);
  assert.equal(r.status, 401);
});
await check('locks out after repeated failures', async () => {
  let r; for (let i = 0; i < 11; i++) r = await worker.fetch(req('https://ga.example.com/platform/api/tenants', { headers: { authorization: 'Bearer nope' + i, 'cf-connecting-ip': '203.0.113.66' } }), env);
  assert.equal(r.status, 429);
  r = await worker.fetch(req('https://ga.example.com/platform/api/tenants', { headers: { authorization: 'Bearer ' + PTOK, 'cf-connecting-ip': '203.0.113.66' } }), env);
  assert.equal(r.status, 429, 'even the right token is refused while locked out');
});
await check('operator API is not served on tenant hosts', async () => {
  const r = await worker.fetch(req('https://acme.ga.example.com/platform/api/tenants', { headers: { authorization: 'Bearer ' + PTOK } }), env);
  assert.notEqual(r.status, 200);
});
let acme, beta;
await check('creates tenants and returns their own bootstrap token', async () => {
  let r = await op(env, 'POST', '/tenants', { slug: 'acme', name: 'Acme Ltd' }); assert.equal(r.status, 201); acme = await r.json();
  r = await op(env, 'POST', '/tenants', { slug: 'beta', name: 'Bêta Inc.' }); assert.equal(r.status, 201); beta = await r.json();
  assert.equal(acme.bootstrapToken, (await T.tenantSecrets(ROOT, 'acme', acme.tenant.id)).bootstrap);
  assert.notEqual(acme.bootstrapToken, beta.bootstrapToken);
  assert.equal(acme.url, 'https://acme.ga.example.com/app/');
});
await check('refuses bad and duplicate slugs', async () => {
  assert.equal((await op(env, 'POST', '/tenants', { slug: 'admin', name: 'X Corp' })).status, 400);
  assert.equal((await op(env, 'POST', '/tenants', { slug: 'Bad_Slug', name: 'X Corp' })).status, 400);
  assert.equal((await op(env, 'POST', '/tenants', { slug: 'okay', name: '<script>' })).status, 400);
  assert.equal((await op(env, 'POST', '/tenants', { slug: 'acme', name: 'Again' })).status, 409);
});

console.log('\nIsolation');
await check('each tenant reaches only its own instance', async () => {
  const a = await (await worker.fetch(req('https://acme.ga.example.com/api/me'), env)).json();
  const b = await (await worker.fetch(req('https://beta.ga.example.com/api/me'), env)).json();
  assert.equal(a.served, 'tenant:acme'); assert.equal(b.served, 'tenant:beta');
});
await check('containers get derived keys, never the root secret or platform token', async () => {
  const ea = containers.get('tenant:acme').started.env, eb = containers.get('tenant:beta').started.env;
  assert.equal(ea.GA_MASTER_SECRET, (await T.tenantSecrets(ROOT, 'acme', acme.tenant.id)).master);
  assert.notEqual(ea.GA_MASTER_SECRET, eb.GA_MASTER_SECRET); assert.notEqual(ea.GA_INTERNAL_TOKEN, eb.GA_INTERNAL_TOKEN);
  for (const e of [ea, eb]) { const all = JSON.stringify(e); assert.ok(!all.includes(ROOT) && !all.includes(PTOK) && !all.includes('single-bootstrap')); }
  assert.equal(ea.GA_PUBLIC_URL, 'https://acme.ga.example.com'); assert.equal(ea.GA_ALLOWED_HOSTS, 'container,acme.ga.example.com');
});
await check('client-supplied tenant and internal headers are stripped', async () => {
  const r = await (await worker.fetch(req('https://acme.ga.example.com/api/me', { headers: { 'x-ga-tenant': 'beta', 'x-ga-internal': 'guess', 'x-ga-tenant-id': 'x' } }), env)).json();
  assert.equal(r.served, 'tenant:acme');
  for (const h of ['x-ga-tenant', 'x-ga-internal', 'x-ga-tenant-id', 'x-ga-tenant-name']) assert.ok(!(h in r.headers), h + ' reached the container');
});
await check('a Durable Object refuses another tenant (defence behind the Worker)', async () => {
  const r = await env.GA.getByName('tenant:acme').fetch(req('https://x/api/me', { headers: { 'x-ga-tenant': 'beta', 'x-ga-tenant-id': beta.tenant.id } }));
  assert.equal(r.status, 409);
  const r2 = await env.GA.getByName('tenant:acme').fetch(req('https://x/api/me', { headers: { 'x-ga-tenant': 'acme', 'x-ga-tenant-id': 'forged-id' } }));
  assert.equal(r2.status, 409);
});
await check('internal /_ga routes are unreachable from outside', async () => {
  assert.equal((await worker.fetch(req('https://acme.ga.example.com/_ga/export/db'), env)).status, 404);
});
await check('unknown organisations and the operator host do not reach any instance', async () => {
  assert.equal((await worker.fetch(req('https://nobody.ga.example.com/api/me'), env)).status, 404);
  assert.equal((await worker.fetch(req('https://ga.example.com/api/me'), env)).status, 404);
  assert.equal((await worker.fetch(req('https://other.workers.dev/api/me'), env)).status, 404);
  assert.ok(!env.GA._inst.has('tenant:nobody') && !env.GA._inst.has('main'));
});
await check('backups go to each tenant\'s own R2 prefix', async () => {
  await env.GA.getByName('tenant:acme').backup(); await env.GA.getByName('tenant:beta').backup();
  const keys = [...env.BACKUPS._m.keys()];
  assert.ok(keys.includes('tenants/acme/state/latest.db') && keys.includes('tenants/beta/state/latest.db'));
  assert.ok(keys.every((k) => k.startsWith('tenants/acme/') || k.startsWith('tenants/beta/')), keys.join());
  assert.match(new TextDecoder().decode(env.BACKUPS._m.get('tenants/acme/state/latest.db')), /^db-of-tenant:acme/);
});
await check('a cold start restores only the tenant\'s own backup', async () => {
  const fresh = makeEnv(); fresh.BACKUPS = env.BACKUPS; fresh.CONTROL = env.CONTROL;
  await worker.fetch(req('https://beta.ga.example.com/api/me'), fresh);
  const got = new TextDecoder().decode(containers.get('tenant:beta').imported);
  assert.ok(got.includes('db-of-tenant:beta') && !got.includes('tenant:acme'));
});

console.log('\nSuspend, resume, delete');
await check('suspending blocks the tenant immediately; others are unaffected', async () => {
  assert.equal((await op(env, 'POST', '/tenants/acme/suspend')).status, 200);
  assert.equal((await worker.fetch(req('https://acme.ga.example.com/api/me'), env)).status, 403);
  assert.equal((await env.GA.getByName('tenant:acme').fetch(req('https://x/api/me', { headers: { 'x-ga-tenant': 'acme', 'x-ga-tenant-id': acme.tenant.id } }))).status, 403, 'the instance itself refuses too');
  assert.equal((await worker.fetch(req('https://beta.ga.example.com/api/me'), env)).status, 200);
  assert.equal((await op(env, 'POST', '/tenants/acme/resume')).status, 200);
  assert.equal((await worker.fetch(req('https://acme.ga.example.com/api/me'), env)).status, 200);
});
await check('delete needs explicit confirmation', async () => {
  assert.equal((await op(env, 'DELETE', '/tenants/acme')).status, 400);
});
await check('delete purges only that tenant\'s backups and stops its container', async () => {
  const r = await op(env, 'DELETE', '/tenants/acme?confirm=acme'); assert.equal(r.status, 200);
  const keys = [...env.BACKUPS._m.keys()];
  assert.ok(!keys.some((k) => k.startsWith('tenants/acme/')) && keys.some((k) => k.startsWith('tenants/beta/')));
  assert.ok(containers.get('tenant:acme').destroyed);
  assert.equal((await worker.fetch(req('https://acme.ga.example.com/api/me'), env)).status, 404);
});
await check('a re-created tenant with the same name gets new keys and a clean start', async () => {
  const r = await op(env, 'POST', '/tenants', { slug: 'acme', name: 'Acme Two' }); assert.equal(r.status, 201);
  const again = await r.json(); assert.notEqual(again.tenant.id, acme.tenant.id); assert.notEqual(again.bootstrapToken, acme.bootstrapToken);
  const res = await worker.fetch(req('https://acme.ga.example.com/api/me'), env); assert.equal(res.status, 200);
  assert.equal(containers.get('tenant:acme').started.env.GA_MASTER_SECRET, (await T.tenantSecrets(ROOT, 'acme', again.tenant.id)).master);
});
await check('operator actions are in a verifiable hash chain', async () => {
  const j = await (await op(env, 'GET', '/audit')).json();
  assert.ok(j.verify.ok && j.verify.checked >= 7, JSON.stringify(j.verify));
  assert.deepEqual(j.entries.map((e) => e.action).slice(0, 3), ['tenant.create', 'tenant.purged', 'tenant.deleted']);
  env.CONTROL.getByName('registry').sql.exec("UPDATE audit SET actor='someone-else' WHERE id=2");
  assert.equal((await (await op(env, 'GET', '/audit')).json()).verify.ok, false);
});

console.log('\nSingle-instance mode (multi-tenancy off)');
await check('unchanged behaviour and spoofed tenant headers cannot re-key the instance', async () => {
  const s = makeEnv({ GA_TENANT_DOMAIN: '' });
  const r = await (await worker.fetch(req('https://x.workers.dev/api/me', { headers: { 'x-ga-tenant': 'acme', 'x-ga-tenant-id': 'id' } }), s)).json();
  assert.equal(r.served, 'main');
  const e = containers.get('main').started.env;
  assert.equal(e.GA_MASTER_SECRET, ROOT); assert.equal(e.GA_BOOTSTRAP_TOKEN, 'single-bootstrap');
  assert.equal(await s.GA.getByName('main').tenant(), null);
  assert.equal((await s.GA.getByName('main').fetch(req('https://x/api/me', { headers: { 'x-ga-tenant': 'acme' } }))).status, 409);
  await s.GA.getByName('main').backup();
  assert.ok([...s.BACKUPS._m.keys()].every((k) => k.startsWith('state/') || k.startsWith('daily/')));
  assert.equal((await worker.fetch(req('https://x.workers.dev/platform/api/tenants', { headers: { authorization: 'Bearer ' + PTOK } }), s)).status, 200, 'static asset path, not the operator API');
  assert.equal(await (await worker.fetch(req('https://x.workers.dev/platform/api/tenants', { headers: { authorization: 'Bearer ' + PTOK } }), s)).text(), 'asset');
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
