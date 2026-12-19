// GuardianAngel on Cloudflare — one app, two layers:
//  • Static pages (home, user guide, console shell) are served from Workers Static Assets at the edge.
//  • Everything dynamic (/api, /v1, /mcp, /hooks, /health) goes to a Cloudflare Container running the same Docker image
//    as self-hosted installs, driven by a GuardianAngel Durable Object.
//
// Multi-tenancy (silo model) — set GA_TENANT_DOMAIN (e.g. "ga.example.com") and route "*.ga.example.com/*" to this
// Worker. Each tenant <slug>.ga.example.com gets its OWN Durable Object, container, SQLite database, encryption keys
// (derived per tenant from GA_MASTER_SECRET, which never enters a container), bootstrap token and R2 backup prefix.
// One tenant's compromise cannot read another tenant's data or keys. Operators manage tenants through the platform
// API on GA_TENANT_DOMAIN itself (bearer GA_PLATFORM_TOKEN, optionally behind Cloudflare Access). Without
// GA_TENANT_DOMAIN the Worker behaves exactly as the single-instance deployment did.
//
// Repository tests: Cloudflare runs one container per instance, so there is no isolated runner. GuardianAngel then never
// executes repository code (fixes are verified by feature inventory and flagged for review) — see src/harness/runner.js.
// Persistence: the container disk is temporary, so the Durable Object copies a consistent SQLite backup and the
// sealed key file to R2 every few minutes (only when something changed) and restores them on every cold start.
import { DurableObject } from 'cloudflare:workers';
import { route, slugOk, tenantSecrets, safeEqual, sha256hex, r2Prefix, verifyAccessJwt } from './tenancy.js';

const PORT = 4000;
// Dynamic paths served by the container (plain prefix match: no regex on request input).
const APP_ROOTS = ['/api', '/v1', '/mcp', '/hooks', '/health', '/chat/completions'];
const isApp = (p) => APP_ROOTS.some((r) => p === r || p.startsWith(r + '/'));
const BACKUP_EVERY_MS = 5 * 60 * 1000;
const DAILY_KEEP = 30;
const INTERNAL_HEADERS = ['x-ga-internal', 'x-ga-tenant', 'x-ga-tenant-id', 'x-ga-tenant-name'];
/** Copy of a request without any client-supplied internal/routing header. */
function strip(request, set = {}) {
  const headers = new Headers(request.headers);
  for (const h of INTERNAL_HEADERS) headers.delete(h);
  for (const [k, v] of Object.entries(set)) headers.set(k, v);
  return new Request(request, { headers });
}
const json = (o, status = 200, headers = {}) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers } });

// Tenant registry lookups are cached briefly per isolate; suspension is also pushed to the tenant's Durable Object,
// so it takes effect immediately there regardless of this cache.
const cache = new Map();
async function lookup(env, slug) {
  const c = cache.get(slug); if (c && c.at > Date.now() - 30000) return c.t;
  const t = await env.CONTROL.getByName('registry').get(slug);
  cache.set(slug, { t, at: Date.now() }); if (cache.size > 5000) cache.clear();
  return t;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/_ga/')) return new Response('Not found', { status: 404 });
    const r = route(url.hostname, env);
    if (r.kind === 'single') return isApp(url.pathname) ? env.GA.getByName('main').fetch(strip(request)) : env.ASSETS.fetch(request);
    if (r.kind === 'platform') {
      if (url.pathname.startsWith('/platform/api/')) return platformApi(request, env, url);
      if (isApp(url.pathname)) return json({ error: "This is the operator address. Open your organisation's own address (https://<organisation>." + env.GA_TENANT_DOMAIN + ')' }, 404);
      return env.ASSETS.fetch(request);
    }
    if (r.kind === 'unknown') return isApp(url.pathname) ? json({ error: 'Unknown organisation' }, 404) : env.ASSETS.fetch(request);
    // tenant
    const t = await lookup(env, r.slug);
    if (!t || t.status === 'deleted') return isApp(url.pathname) ? json({ error: 'Unknown organisation' }, 404) : new Response('Unknown organisation', { status: 404 });
    if (t.status !== 'active') return json({ error: 'This organisation is suspended. Contact your provider.' }, 403);
    if (!isApp(url.pathname)) return env.ASSETS.fetch(request);
    // never trust client-supplied routing headers: strip, then set from the registry
    return env.GA.getByName('tenant:' + t.slug).fetch(strip(request, { 'x-ga-tenant': t.slug, 'x-ga-tenant-id': t.id, 'x-ga-tenant-name': encodeURIComponent(t.name) }));
  },
};

// ---------------- operator (platform) API ----------------
const fails = new Map();
async function platformApi(request, env, url) {
  if (!env.GA_PLATFORM_TOKEN || env.GA_PLATFORM_TOKEN.length < 32) return json({ error: 'Not found' }, 404); // disabled until configured
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const f = fails.get(ip); if (f && f.n >= 10 && f.at > Date.now() - 900000) return json({ error: 'Too many failed attempts' }, 429);
  // Layer 1 (optional, recommended): Cloudflare Access in front of the operator host.
  if (env.GA_ACCESS_AUD && env.GA_ACCESS_TEAM_DOMAIN) {
    const issuer = `https://${env.GA_ACCESS_TEAM_DOMAIN}`;
    const certs = await (await fetch(`${issuer}/cdn-cgi/access/certs`, { cf: { cacheTtl: 300 } })).json().catch(() => null);
    if (!certs || !(await verifyAccessJwt(request.headers.get('cf-access-jwt-assertion'), { certs, aud: env.GA_ACCESS_AUD, issuer }))) return json({ error: 'Cloudflare Access required' }, 401);
  }
  // Layer 2: the platform token.
  const auth = request.headers.get('authorization') || '';
  if (!auth.startsWith('Bearer ') || !(await safeEqual(auth.slice(7), env.GA_PLATFORM_TOKEN))) {
    fails.set(ip, { n: (f && f.at > Date.now() - 900000 ? f.n : 0) + 1, at: Date.now() }); if (fails.size > 10000) fails.clear();
    return json({ error: 'Unauthorized' }, 401);
  }
  const actor = request.headers.get('cf-access-authenticated-user-email') || 'platform-token';
  const ctl = env.CONTROL.getByName('registry');
  const p = url.pathname.replace(/^\/platform\/api/, '');
  const m = /^\/tenants\/([a-z0-9-]+)(?:\/(suspend|resume))?$/.exec(p);
  try {
    if (request.method === 'GET' && p === '/tenants') return json({ tenants: await ctl.list(), domain: env.GA_TENANT_DOMAIN });
    if (request.method === 'GET' && p === '/audit') return json({ entries: await ctl.auditLog(+url.searchParams.get('limit') || 200), verify: await ctl.verifyAudit() });
    if (request.method === 'POST' && p === '/tenants') {
      if (!String(request.headers.get('content-type') || '').includes('application/json')) return json({ error: 'JSON only' }, 415);
      const b = await request.json().catch(() => ({}));
      const t = await ctl.create(String(b.slug || '').toLowerCase(), String(b.name || '').trim(), actor);
      const s = await tenantSecrets(env.GA_MASTER_SECRET, t.slug, t.id);
      cache.delete(t.slug);
      return json({ tenant: t, url: `https://${t.slug}.${env.GA_TENANT_DOMAIN}/app/`, bootstrapToken: s.bootstrap, note: 'The bootstrap token creates the first admin of this organisation. Send it over a secure channel; it stops working once the admin exists.' }, 201);
    }
    if (m && request.method === 'POST' && m[2]) {
      const status = m[2] === 'suspend' ? 'suspended' : 'active';
      const t = await ctl.setStatus(m[1], status, actor); cache.delete(m[1]);
      await env.GA.getByName('tenant:' + m[1]).setSuspended(status === 'suspended');
      return json({ tenant: t });
    }
    if (m && request.method === 'DELETE' && !m[2]) {
      if (url.searchParams.get('confirm') !== m[1]) return json({ error: `Add ?confirm=${m[1]} to delete this organisation and ALL its data permanently` }, 400);
      await ctl.setStatus(m[1], 'deleted', actor); cache.delete(m[1]);
      const purged = await env.GA.getByName('tenant:' + m[1]).purge();
      await ctl.remove(m[1], actor, purged);
      return json({ deleted: m[1], purged });
    }
    return json({ error: 'Not found' }, 404);
  } catch (e) { return json({ error: e.message }, e.status || 400); }
}

// ---------------- tenant registry (one Durable Object, SQLite) ----------------
export class GuardianAngelControl extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS tenants(slug TEXT PRIMARY KEY, id TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT, action TEXT, target TEXT, detail TEXT, prev TEXT, hash TEXT);`);
  }
  row(slug) { return this.sql.exec('SELECT slug,id,name,status,created,updated FROM tenants WHERE slug=?', slug).toArray()[0] || null; }
  async get(slug) { return this.row(slug); }
  async list() { return this.sql.exec('SELECT slug,name,status,created,updated FROM tenants ORDER BY slug').toArray(); }
  async audit(actor, action, target, detail = {}) {
    const prev = this.sql.exec('SELECT hash FROM audit ORDER BY id DESC LIMIT 1').toArray()[0]?.hash || 'GENESIS';
    const ts = Date.now(), d = JSON.stringify(detail);
    const hash = await sha256hex([prev, ts, actor, action, target, d].join('|'));
    this.sql.exec('INSERT INTO audit(ts,actor,action,target,detail,prev,hash) VALUES(?,?,?,?,?,?,?)', ts, actor, action, target, d, prev, hash);
  }
  async auditLog(limit = 200) { return this.sql.exec('SELECT id,ts,actor,action,target,detail,hash FROM audit ORDER BY id DESC LIMIT ?', Math.min(1000, Math.max(1, limit))).toArray(); }
  async verifyAudit() {
    let prev = 'GENESIS', n = 0;
    for (const r of this.sql.exec('SELECT * FROM audit ORDER BY id').toArray()) {
      if (r.prev !== prev || r.hash !== (await sha256hex([prev, r.ts, r.actor, r.action, r.target, r.detail].join('|')))) return { ok: false, brokenAt: r.id, checked: n };
      prev = r.hash; n++;
    }
    return { ok: true, checked: n };
  }
  async create(slug, name, actor) {
    if (!slugOk(slug)) throw Object.assign(new Error('slug: 3–32 lowercase letters, digits or single dashes, starting with a letter (not a reserved name)'), { status: 400 });
    if (!/^[\p{L}\p{N} .,&'()-]{2,80}$/u.test(name)) throw Object.assign(new Error('name: 2–80 characters'), { status: 400 });
    if (this.row(slug)) throw Object.assign(new Error('An organisation with this slug exists'), { status: 409 });
    const id = crypto.randomUUID(), now = Date.now();
    this.sql.exec('INSERT INTO tenants(slug,id,name,status,created,updated) VALUES(?,?,?,?,?,?)', slug, id, name, 'active', now, now);
    await this.audit(actor, 'tenant.create', slug, { name, id });
    return this.row(slug);
  }
  async setStatus(slug, status, actor) {
    const t = this.row(slug); if (!t) throw Object.assign(new Error('Unknown organisation'), { status: 404 });
    this.sql.exec('UPDATE tenants SET status=?, updated=? WHERE slug=?', status, Date.now(), slug);
    await this.audit(actor, 'tenant.' + status, slug, { from: t.status });
    return this.row(slug);
  }
  async remove(slug, actor, purged) { this.sql.exec('DELETE FROM tenants WHERE slug=?', slug); await this.audit(actor, 'tenant.purged', slug, purged || {}); }
}

// ---------------- one GuardianAngel instance (one per tenant) ----------------
export class GuardianAngel extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ready = false;
    if (ctx.container?.running) {
      // Durable Object restarted (deploy/eviction) while the container kept running: keep its live state.
      this.ready = true;
      this.watch();
    }
  }

  async tenant() { return (this._tenant ??= (await this.ctx.storage.get('tenant')) || null); }
  prefix() { return r2Prefix(this._tenant?.slug); }

  async token() {
    let t = await this.ctx.storage.get('internalToken');
    if (!t) { t = crypto.randomUUID() + crypto.randomUUID(); await this.ctx.storage.put('internalToken', t); }
    return t;
  }

  watch() {
    this.ctx.waitUntil(this.ctx.container.monitor().catch((e) => console.error('container error', e)).finally(() => { this.ready = false; }));
  }

  internalFetch(path, init = {}) {
    return this.token().then((t) => this.ctx.container.getTcpPort(PORT).fetch(new Request(`http://container${path}`, { ...init, headers: { ...(init.headers || {}), 'x-ga-internal': t, host: 'container' } })));
  }

  async boot(host) {
    const c = this.ctx.container;
    const env = this.env;
    if (!env.GA_MASTER_SECRET) throw new Error('GA_MASTER_SECRET secret is not set (npx wrangler secret put GA_MASTER_SECRET)');
    const t = await this.tenant();
    // Single-tenant: the configured secrets, as before. Tenant: secrets derived for this tenant only.
    const secrets = t ? await tenantSecrets(env.GA_MASTER_SECRET, t.slug, t.id) : { master: env.GA_MASTER_SECRET, bootstrap: env.GA_BOOTSTRAP_TOKEN || '' };
    let fresh = false;
    if (!c.running) {
      fresh = true;
      c.start({
        image: c.images.base,
        instance: env.GA_INSTANCE || 'standard-2',
        enableInternet: true, // AI providers, GitHub/GitLab, OSV.dev, package registries
        env: {
          PORT: String(PORT),
          GA_DATA_DIR: '/data',
          GA_MASTER_SECRET: secrets.master,
          GA_BOOTSTRAP_TOKEN: secrets.bootstrap,
          GA_INTERNAL_TOKEN: await this.token(),
          GA_PUBLIC_URL: t ? `https://${host}` : env.GA_PUBLIC_URL || `https://${host}`,
          GA_ALLOWED_HOSTS: t ? `container,${host}` : `container,${host},${new URL(env.GA_PUBLIC_URL || `https://${host}`).host}`,
          GA_TRUST_PROXY: '1',
          ...(t ? { GA_TENANT: t.slug, GA_TENANT_NAME: t.name } : {}),
        },
      });
      this.watch();
    }
    // Wait for the HTTP server (cold start incl. image pull can take a while on first deploy).
    const deadline = Date.now() + 120000;
    for (;;) {
      try { const r = await c.getTcpPort(PORT).fetch(new Request('http://container/health', { headers: { host: 'container' } })); if (r.ok) break; } catch {}
      if (Date.now() > deadline) throw new Error('GuardianAngel container did not become healthy in time');
      await new Promise((r) => setTimeout(r, 750));
    }
    if (fresh) await this.restore();
    this.ready = true;
    if (!(await this.ctx.storage.getAlarm())) await this.ctx.storage.setAlarm(Date.now() + BACKUP_EVERY_MS);
  }

  async restore() {
    const P = this.prefix();
    const keys = await this.env.BACKUPS.get(P + 'state/keys.sealed.json');
    const db = await this.env.BACKUPS.get(P + 'state/latest.db');
    if (!keys || !db) { console.log('No backup in R2 yet — starting fresh'); return; }
    const k = new Uint8Array(await keys.arrayBuffer());
    const d = new Uint8Array(await db.arrayBuffer());
    const body = new Uint8Array(4 + k.length + d.length);
    new DataView(body.buffer).setUint32(0, k.length); body.set(k, 4); body.set(d, 4 + k.length);
    const r = await this.internalFetch('/_ga/import', { method: 'PUT', body });
    if (!r.ok) throw new Error('Restore from R2 failed: ' + (await r.text()));
    console.log('Restored GuardianAngel state from R2 backup taken', db.uploaded?.toISOString());
  }

  async backup() {
    if (!this.ctx.container?.running || !this.ready) return;
    await this.tenant(); const P = this.prefix();
    const r = await this.internalFetch('/_ga/export/db?ifChanged=1');
    if (r.status === 204) return;
    if (!r.ok) throw new Error('export failed ' + r.status);
    const bytes = await r.arrayBuffer();
    const keys = await (await this.internalFetch('/_ga/export/keys')).text();
    await this.env.BACKUPS.put(P + 'state/keys.sealed.json', keys);
    await this.env.BACKUPS.put(P + 'state/latest.db', bytes);
    const day = new Date().toISOString().slice(0, 10);
    await this.env.BACKUPS.put(`${P}daily/${day}.db`, bytes); // overwritten through the day; one point-in-time copy per day
    const old = await this.env.BACKUPS.list({ prefix: P + 'daily/' });
    const days = old.objects.map((o) => o.key).sort();
    for (const k of days.slice(0, Math.max(0, days.length - DAILY_KEEP))) await this.env.BACKUPS.delete(k);
  }

  async alarm() {
    if (await this.ctx.storage.get('purged')) return;
    try { await this.backup(); } catch (e) { console.error('backup failed', e); }
    await this.ctx.storage.setAlarm(Date.now() + BACKUP_EVERY_MS);
  }

  /** Operator: stop serving this tenant at once (the Worker's registry cache may lag up to 30 s). */
  async setSuspended(on) { await this.ctx.storage.put('suspended', !!on); }

  /** Operator: delete this tenant permanently — container, backups (its R2 prefix only) and Durable Object state. */
  async purge() {
    const t = await this.tenant(); if (!t) return { objects: 0 };
    const P = this.prefix(); if (!P) throw new Error('refusing to purge without a tenant prefix');
    let n = 0, cursor;
    do { const l = await this.env.BACKUPS.list({ prefix: P, cursor }); const keys = l.objects.map((o) => o.key); if (keys.length) { await this.env.BACKUPS.delete(keys); n += keys.length; } cursor = l.truncated ? l.cursor : undefined; } while (cursor);
    try { if (this.ctx.container?.running) await this.ctx.container.destroy('tenant deleted'); } catch (e) { console.error('container stop failed', e); }
    this.ready = false;
    await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); this._tenant = null; await this.ctx.storage.put('purged', t.id);
    return { objects: n };
  }

  async fetch(request) {
    // Tenant identity comes only from the Worker (clients cannot reach a Durable Object directly). It is pinned on
    // first use: a Durable Object never serves a different tenant than the one it was created for.
    const slug = request.headers.get('x-ga-tenant'), tid = request.headers.get('x-ga-tenant-id');
    // Second check, independent of the Worker: a tenant object is named "tenant:<slug>" and serves only that slug;
    // the single-instance object ("main") never accepts tenant headers.
    const name = this.ctx.id.name;
    if (name !== undefined && (name.startsWith('tenant:') ? slug !== name.slice(7) : !!slug)) return json({ error: 'Tenant mismatch' }, 409);
    if (slug) {
      const cur = await this.tenant();
      const purged = await this.ctx.storage.get('purged');
      if (purged && purged === tid) return json({ error: 'Unknown organisation' }, 404); // stale route to a deleted tenant
      if (purged) await this.ctx.storage.delete('purged'); // the slug was re-used by a NEW tenant (new id, new keys)
      if (!cur) { this._tenant = { slug, id: tid, name: decodeURIComponent(request.headers.get('x-ga-tenant-name') || slug) }; await this.ctx.storage.put('tenant', this._tenant); }
      else if (cur.slug !== slug || cur.id !== tid) return json({ error: 'Tenant mismatch' }, 409);
      if (await this.ctx.storage.get('suspended')) return json({ error: 'This organisation is suspended. Contact your provider.' }, 403);
    }
    const url = new URL(request.url);
    if (!this.ready) {
      this.starting ??= this.boot(url.host).finally(() => { this.starting = undefined; });
      try { await this.starting; }
      catch (e) { return json({ error: 'GuardianAngel is starting or misconfigured: ' + e.message }, 503, { 'retry-after': '5' }); }
    }
    const fwd = new URL(request.url); fwd.protocol = 'http:'; fwd.host = 'container';
    const headers = new Headers(request.headers);
    for (const h of INTERNAL_HEADERS) headers.delete(h);
    headers.set('host', 'container');
    headers.set('x-forwarded-for', request.headers.get('cf-connecting-ip') || '');
    headers.set('x-forwarded-proto', 'https');
    return this.ctx.container.getTcpPort(PORT).fetch(new Request(fwd, { method: request.method, headers, body: request.body, redirect: 'manual' }));
  }
}
