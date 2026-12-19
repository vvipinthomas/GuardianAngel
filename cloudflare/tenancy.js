// Multi-tenant ("silo") helpers shared by the Cloudflare Worker and the tests. No Cloudflare-only imports: everything
// here runs on Workers and on Node.js 22+ (WebCrypto).
//
// Silo model: every tenant (customer organisation) gets its OWN GuardianAngel instance — its own container, SQLite
// database, encryption keys, bootstrap token and R2 backup prefix. Nothing is shared between tenants except the
// stateless Worker that routes requests by host name (<tenant>.<GA_TENANT_DOMAIN>).

export const RESERVED = new Set(['www', 'admin', 'platform', 'api', 'app', 'mail', 'smtp', 'imap', 'status', 'static', 'assets', 'cdn', 'docs', 'guide', 'auth', 'login', 'sso', 'ns1', 'ns2', 'mx', 'ftp', 'test', 'staging']);

/** Tenant slugs are DNS labels: 3–32 chars, lowercase letters, digits and single dashes, starting with a letter. */
export function slugOk(s) {
  return typeof s === 'string' && /^[a-z][a-z0-9-]{1,30}[a-z0-9]$/.test(s) && !s.includes('--') && !RESERVED.has(s);
}

/**
 * Decide what a request host is.
 *  single   — multi-tenancy is off (GA_TENANT_DOMAIN unset): the original one-instance deployment.
 *  platform — the operator host (GA_TENANT_DOMAIN itself, or GA_PLATFORM_HOST).
 *  tenant   — <slug>.<GA_TENANT_DOMAIN>.
 *  unknown  — anything else (e.g. the workers.dev address while multi-tenancy is on).
 */
export function route(hostname, env = {}) {
  const base = String(env.GA_TENANT_DOMAIN || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!base) return { kind: 'single' };
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const platform = String(env.GA_PLATFORM_HOST || '').trim().toLowerCase();
  if (h === base || (platform && h === platform)) return { kind: 'platform' };
  if (!h.endsWith('.' + base)) return { kind: 'unknown' };
  const label = h.slice(0, -(base.length + 1));
  if (label.includes('.') || !slugOk(label)) return { kind: 'unknown' };
  return { kind: 'tenant', slug: label };
}

const enc = new TextEncoder();
const b64u = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };

/** HKDF-SHA-256(root, info) → 32 bytes, base64url. Domain-separated from every other use of the root secret. */
export async function derive(root, info) {
  if (!root || String(root).length < 32) throw new Error('GA_MASTER_SECRET must be at least 32 characters in multi-tenant mode');
  const key = await crypto.subtle.importKey('raw', enc.encode(String(root)), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode('GuardianAngel/tenant-keys/v1'), info: enc.encode(info) }, key, 256);
  return b64u(bits);
}

/**
 * Per-tenant secrets. The tenant's random id is part of the input, so a tenant that is deleted and re-created under
 * the same name gets new keys and can never open the old tenant's backups. A tenant container only ever receives its
 * own derived values — never the root secret.
 */
export async function tenantSecrets(root, slug, id) {
  return { master: await derive(root, `master|${slug}|${id}`), bootstrap: await derive(root, `bootstrap|${slug}|${id}`) };
}

/** Constant-time string comparison (hash both, then compare every byte). */
export async function safeEqual(a, b) {
  const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(String(a ?? ''))), crypto.subtle.digest('SHA-256', enc.encode(String(b ?? '')))]);
  const p = new Uint8Array(x), q = new Uint8Array(y); let d = 0;
  for (let i = 0; i < p.length; i++) d |= p[i] ^ q[i];
  return d === 0 && String(a ?? '').length > 0;
}

export const sha256hex = async (s) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)))].map((b) => b.toString(16).padStart(2, '0')).join('');

/** R2 key prefix for a tenant's backups ('' for the single-tenant deployment, which keeps its original layout). */
export const r2Prefix = (slug) => (slug ? `tenants/${slug}/` : '');

/**
 * Verify a Cloudflare Access JWT (RS256) for the operator API, as a second factor in front of the platform token.
 * certs: the JSON from https://<team>.cloudflareaccess.com/cdn-cgi/access/certs
 */
export async function verifyAccessJwt(token, { certs, aud, issuer, now = Date.now() }) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return false;
  const dec = (s) => JSON.parse(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)));
  let head, claims; try { head = dec(parts[0]); claims = dec(parts[1]); } catch { return false; }
  if (head.alg !== 'RS256') return false;
  const jwk = (certs?.keys || []).find((k) => k.kid === head.kid); if (!jwk) return false;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const sig = Uint8Array.from(atob(parts[2].replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((parts[2].length + 3) % 4)), (c) => c.charCodeAt(0));
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, enc.encode(parts[0] + '.' + parts[1])))) return false;
  const t = Math.floor(now / 1000);
  return [].concat(claims.aud).includes(aud) && claims.iss === issuer && claims.exp > t && (!claims.nbf || claims.nbf <= t + 60);
}
