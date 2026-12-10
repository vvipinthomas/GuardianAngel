// GuardianAngel on Cloudflare — one app, two layers:
//  • Static pages (home, user guide, console shell) are served from Workers Static Assets at the edge.
//  • Everything dynamic (/api, /v1, /mcp, /hooks, /health) goes to ONE Cloudflare Container running the same
//    Docker image as self-hosted installs, driven by the GuardianAngel Durable Object below.
// Persistence: the container disk is temporary, so the Durable Object copies a consistent SQLite backup and the
// sealed key file to R2 every few minutes (only when something changed) and restores them on every cold start.
import { DurableObject } from 'cloudflare:workers';

const PORT = 4000;
const APP = /^\/(api|v1|mcp|hooks|health|chat\/completions)(\/|$)/;
const BACKUP_EVERY_MS = 5 * 60 * 1000;
const DAILY_KEEP = 30;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/_ga/')) return new Response('Not found', { status: 404 });
    if (APP.test(url.pathname)) return env.GA.getByName('main').fetch(request);
    return env.ASSETS.fetch(request);
  },
};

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
          GA_MASTER_SECRET: env.GA_MASTER_SECRET,
          GA_BOOTSTRAP_TOKEN: env.GA_BOOTSTRAP_TOKEN || '',
          GA_INTERNAL_TOKEN: await this.token(),
          GA_PUBLIC_URL: env.GA_PUBLIC_URL || `https://${host}`,
          GA_ALLOWED_HOSTS: `container,${host},${new URL(env.GA_PUBLIC_URL || `https://${host}`).host}`,
          GA_TRUST_PROXY: '1',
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
    const keys = await this.env.BACKUPS.get('state/keys.sealed.json');
    const db = await this.env.BACKUPS.get('state/latest.db');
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
    const r = await this.internalFetch('/_ga/export/db?ifChanged=1');
    if (r.status === 204) return;
    if (!r.ok) throw new Error('export failed ' + r.status);
    const bytes = await r.arrayBuffer();
    const keys = await (await this.internalFetch('/_ga/export/keys')).text();
    await this.env.BACKUPS.put('state/keys.sealed.json', keys);
    await this.env.BACKUPS.put('state/latest.db', bytes);
    const day = new Date().toISOString().slice(0, 10);
    await this.env.BACKUPS.put(`daily/${day}.db`, bytes); // overwritten through the day; one point-in-time copy per day
    const old = await this.env.BACKUPS.list({ prefix: 'daily/' });
    const days = old.objects.map((o) => o.key).sort();
    for (const k of days.slice(0, Math.max(0, days.length - DAILY_KEEP))) await this.env.BACKUPS.delete(k);
  }

  async alarm() {
    try { await this.backup(); } catch (e) { console.error('backup failed', e); }
    await this.ctx.storage.setAlarm(Date.now() + BACKUP_EVERY_MS);
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (!this.ready) {
      this.starting ??= this.boot(url.host).finally(() => { this.starting = undefined; });
      try { await this.starting; }
      catch (e) { return Response.json({ error: 'GuardianAngel is starting or misconfigured: ' + e.message }, { status: 503, headers: { 'retry-after': '5' } }); }
    }
    const fwd = new URL(request.url); fwd.protocol = 'http:'; fwd.host = 'container';
    const headers = new Headers(request.headers);
    headers.set('host', 'container');
    headers.set('x-forwarded-for', request.headers.get('cf-connecting-ip') || '');
    headers.set('x-forwarded-proto', 'https');
    headers.delete('x-ga-internal');
    return this.ctx.container.getTcpPort(PORT).fetch(new Request(fwd, { method: request.method, headers, body: request.body, redirect: 'manual' }));
  }
}
