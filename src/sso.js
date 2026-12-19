// Single sign-on over OpenID Connect: Microsoft Entra ID plus any standards-compliant OIDC provider
// (Google Workspace, Okta, Auth0, Keycloak, Ping, JumpCloud…). Authorization-code flow with PKCE,
// a single-use state bound to the browser, nonce, and full ID-token validation (signature via the
// provider's JWKS, issuer, audience, expiry). No third-party libraries.
import crypto from 'node:crypto';
import { get, all, run, id, now, audit } from './db.js';
import { seal, open, randomToken, sha256, safeEqual } from './crypto.js';
import { ROLES, createSession, assertCanSignIn, activeAdmins } from './auth.js';
import { insertUser, domainOk, registration } from './accounts.js';

export const SSO_KINDS = ['entra', 'oidc'];
const MS = 'https://login.microsoftonline.com';
const MULTI_TENANT = ['common', 'organizations', 'consumers'];
const ROLE_RANK = { developer: 1, auditor: 2, security: 3, admin: 4 };
const bad = (m, status = 400) => Object.assign(new Error(m), { status });
const b64u = (b) => Buffer.from(b).toString('base64url');
const jparse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };

function issuerUrlOk(u) {
  let x; try { x = new URL(u); } catch { return false; }
  return x.protocol === 'https:' || (x.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(x.hostname)); // http only for local test IdPs
}

// ---------------- provider configuration (admin) ----------------
export function listProviders() {
  return all('SELECT id,name,kind,issuer,tenant,client_id,secret_sealed IS NOT NULL has_secret,enabled,allowed_domains,auto_provision,default_role,role_map,trust_mfa,created FROM sso_providers ORDER BY name')
    .map((p) => ({ ...p, allowed_domains: jparse(p.allowed_domains, []), role_map: jparse(p.role_map, {}), users: get('SELECT COUNT(*) c FROM users WHERE sso_provider=?', p.id).c }));
}
export const publicProviders = () => all('SELECT id,name,kind FROM sso_providers WHERE enabled=1 ORDER BY name');

/** role_map accepts {group: role} or "group=role" lines. Group = Entra group object ID / app role / OIDC group name. */
function parseRoleMap(v) {
  const out = {};
  const pairs = typeof v === 'object' && v ? Object.entries(v) : String(v || '').split(/\n+/).map((l) => l.split('=').map((s) => s.trim())).filter((p) => p[0]);
  for (const [g, r] of pairs) { if (!ROLES[r]) throw bad(`Unknown role "${r}" for group ${g}`); out[String(g).slice(0, 200)] = r; }
  return out;
}

export function saveProvider(actor, body) {
  const ex = body.id ? get('SELECT * FROM sso_providers WHERE id=?', body.id) : null;
  if (body.id && !ex) throw bad('Provider not found', 404);
  const kind = body.kind ?? ex?.kind;
  if (!SSO_KINDS.includes(kind)) throw bad('kind must be entra or oidc');
  const name = String(body.name ?? ex?.name ?? '').trim();
  if (!/^[\w .-]{2,40}$/.test(name)) throw bad('Button label: 2–40 letters, digits, spaces or ._-');
  const tenant = kind === 'entra' ? String(body.tenant ?? ex?.tenant ?? '').trim().toLowerCase() : '';
  if (kind === 'entra' && !/^([0-9a-f-]{36}|[a-z0-9.-]+\.[a-z]{2,}|common|organizations|consumers)$/.test(tenant)) throw bad('Tenant: the directory (tenant) ID, a verified domain, or "organizations"');
  const issuer = kind === 'entra' ? `${MS}/${tenant}/v2.0` : String(body.issuer ?? ex?.issuer ?? '').trim().replace(/\/$/, '');
  if (!issuerUrlOk(issuer)) throw bad('Issuer must be an https:// URL');
  const client_id = String(body.client_id ?? ex?.client_id ?? '').trim();
  if (!client_id || client_id.length > 200) throw bad('Client (application) ID is required');
  const allowed = (Array.isArray(body.allowed_domains) ? body.allowed_domains : String(body.allowed_domains ?? (ex ? jparse(ex.allowed_domains, []).join(',') : '')).split(/[\s,]+/)).map((d) => d.trim().toLowerCase().replace(/^@/, '')).filter(Boolean);
  if (MULTI_TENANT.includes(tenant) && !allowed.length) throw bad('A multi-tenant Entra app must list allowed email domains — otherwise any Microsoft account could sign in');
  const default_role = body.default_role ?? ex?.default_role ?? 'developer';
  if (!['developer', 'auditor'].includes(default_role)) throw bad('Default role for new SSO users: developer or auditor (map groups to grant more)');
  const role_map = JSON.stringify(parseRoleMap(body.role_map ?? jparse(ex?.role_map, {})));
  const flag = (k, d) => (body[k] === undefined ? (ex ? ex[k] : d) : body[k] ? 1 : 0);
  const v = { name, kind, issuer, tenant, client_id, enabled: flag('enabled', 1), allowed_domains: JSON.stringify(allowed), auto_provision: flag('auto_provision', 1), default_role, role_map, trust_mfa: flag('trust_mfa', 1) };
  const clash = get('SELECT id FROM sso_providers WHERE name=?', name); if (clash && clash.id !== ex?.id) throw bad('A provider with this label exists', 409);
  const pid = ex?.id || id('sso_');
  if (ex) run('UPDATE sso_providers SET name=?,kind=?,issuer=?,tenant=?,client_id=?,enabled=?,allowed_domains=?,auto_provision=?,default_role=?,role_map=?,trust_mfa=? WHERE id=?', ...Object.values(v), pid);
  else {
    if (!body.client_secret) throw bad('Client secret is required');
    run('INSERT INTO sso_providers(id,name,kind,issuer,tenant,client_id,enabled,allowed_domains,auto_provision,default_role,role_map,trust_mfa,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', pid, ...Object.values(v), now());
  }
  if (body.client_secret) run('UPDATE sso_providers SET secret_sealed=? WHERE id=?', seal(String(body.client_secret), 'sso:' + pid), pid);
  audit(actor, ex ? 'sso.update' : 'sso.create', name, { kind, issuer, client_id, allowed_domains: allowed, auto_provision: !!v.auto_provision, default_role, role_map: JSON.parse(role_map), trust_mfa: !!v.trust_mfa, secretRotated: !!body.client_secret });
  disco.delete(issuer);
  return { id: pid };
}
export function deleteProvider(actor, pid) {
  const p = get('SELECT * FROM sso_providers WHERE id=?', pid); if (!p) throw bad('Provider not found', 404);
  run('DELETE FROM sso_providers WHERE id=?', pid);
  audit(actor, 'sso.delete', p.name);
}

// ---------------- discovery & keys ----------------
const disco = new Map(); const jwksCache = new Map();
async function getJson(url, init = {}) {
  const r = await fetch(url, { ...init, signal: AbortSignal.timeout(15000), headers: { accept: 'application/json', ...(init.headers || {}) } });
  const t = await r.text(); const j = jparse(t, null);
  if (!r.ok) throw bad(`${new URL(url).host} answered ${r.status}: ${(j?.error_description || j?.error || t).toString().slice(0, 200)}`, 502);
  if (!j) throw bad(`${new URL(url).host} did not return JSON`, 502);
  return j;
}
export async function discover(issuer) {
  const c = disco.get(issuer); if (c && c.at > now() - 3600000) return c.cfg;
  const cfg = await getJson(`${issuer}/.well-known/openid-configuration`);
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'issuer']) if (!cfg[k]) throw bad(`Discovery document is missing ${k}`, 502);
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) if (!issuerUrlOk(cfg[k])) throw bad(`${k} must be https`, 502);
  disco.set(issuer, { at: now(), cfg });
  return cfg;
}
async function keyFor(uri, kid) {
  for (const force of [false, true]) {
    let c = jwksCache.get(uri);
    // Refetch on expiry, or once a minute at most when an unknown kid appears (key rotation).
    if (!c || c.at < now() - 3600000 || (force && c.at < now() - 60000)) { c = { at: now(), keys: (await getJson(uri)).keys || [] }; jwksCache.set(uri, c); }
    const k = c.keys.find((x) => x.kid === kid) || (!kid && c.keys.length === 1 ? c.keys[0] : null);
    if (k) return crypto.createPublicKey({ key: k, format: 'jwk' });
  }
  throw bad('ID token is signed with an unknown key', 401);
}

/** Validate an ID token. Exported for tests. */
export async function verifyIdToken(token, { cfg, provider, nonce }) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw bad('Malformed ID token', 401);
  const header = jparse(Buffer.from(parts[0], 'base64url').toString(), {});
  const claims = jparse(Buffer.from(parts[1], 'base64url').toString(), null);
  if (!claims) throw bad('Malformed ID token', 401);
  const algs = { RS256: {}, PS256: { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, ES256: { dsaEncoding: 'ieee-p1363' } };
  if (!algs[header.alg]) throw bad(`Unsupported ID token algorithm ${header.alg}`, 401);
  const key = await keyFor(cfg.jwks_uri, header.kid);
  const ok = crypto.verify('sha256', Buffer.from(parts[0] + '.' + parts[1]), { key, ...algs[header.alg] }, Buffer.from(parts[2], 'base64url'));
  if (!ok) throw bad('ID token signature is invalid', 401);
  const expectIss = provider.kind === 'entra' && MULTI_TENANT.includes(provider.tenant) ? `${MS}/${claims.tid}/v2.0` : cfg.issuer;
  if (claims.iss !== expectIss) throw bad('ID token issuer mismatch', 401);
  const aud = [].concat(claims.aud);
  if (!aud.includes(provider.client_id) || (aud.length > 1 && claims.azp !== provider.client_id)) throw bad('ID token audience mismatch', 401);
  const t = Math.floor(now() / 1000);
  if (!(claims.exp > t - 60)) throw bad('ID token expired', 401);
  if (claims.nbf && claims.nbf > t + 60) throw bad('ID token not yet valid', 401);
  if (!nonce || !safeEqual(claims.nonce || '', nonce)) throw bad('ID token nonce mismatch', 401);
  return claims;
}

// ---------------- sign-in flow ----------------
export async function startSso(providerId, publicUrl) {
  const p = get('SELECT * FROM sso_providers WHERE id=? AND enabled=1', providerId); if (!p) throw bad('Unknown sign-in option', 404);
  const cfg = await discover(p.issuer);
  const state = randomToken(24), nonce = randomToken(24), verifier = randomToken(48), browser = randomToken(24);
  run('DELETE FROM sso_states WHERE created<?', now() - 600000);
  run('INSERT INTO sso_states(state,provider_id,nonce,verifier,browser,created) VALUES(?,?,?,?,?,?)', sha256(state), p.id, nonce, verifier, sha256(browser), now());
  const u = new URL(cfg.authorization_endpoint);
  const q = { client_id: p.client_id, response_type: 'code', redirect_uri: `${publicUrl}/api/sso/callback`, scope: 'openid email profile', state, nonce,
    code_challenge: b64u(crypto.createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', response_mode: 'query', prompt: 'select_account' };
  for (const [k, v] of Object.entries(q)) u.searchParams.set(k, v);
  return { url: u.toString(), browser };
}

const pickRole = (claims, map) => {
  const groups = [...[].concat(claims.groups || []), ...[].concat(claims.roles || [])].map(String);
  let best = null; for (const g of groups) { const r = map[g]; if (r && (!best || ROLE_RANK[r] > ROLE_RANK[best])) best = r; }
  return best;
};

export async function finishSso(q, browserCookie, publicUrl, ip) {
  if (q.error) throw bad(`Sign-in was cancelled or refused: ${String(q.error_description || q.error).slice(0, 200)}`, 401);
  const st = q.state && get('SELECT * FROM sso_states WHERE state=?', sha256(String(q.state)));
  if (st) run('DELETE FROM sso_states WHERE state=?', st.state); // single use
  if (!st || st.created < now() - 600000) throw bad('Sign-in link expired. Start again.', 401);
  if (!browserCookie || !safeEqual(st.browser, sha256(browserCookie))) throw bad('Sign-in must finish in the same browser it started in.', 401);
  const p = get('SELECT * FROM sso_providers WHERE id=? AND enabled=1', st.provider_id); if (!p) throw bad('This sign-in option was removed', 401);
  const cfg = await discover(p.issuer);
  const form = new URLSearchParams({ grant_type: 'authorization_code', code: String(q.code || ''), redirect_uri: `${publicUrl}/api/sso/callback`, client_id: p.client_id,
    client_secret: p.secret_sealed ? open(p.secret_sealed, 'sso:' + p.id) : '', code_verifier: st.verifier });
  const tok = await getJson(cfg.token_endpoint, { method: 'POST', body: form, headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  const claims = await verifyIdToken(tok.id_token, { cfg, provider: p, nonce: st.nonce });

  // The email decides which account the person gets, so it must be one the identity provider has VERIFIED —
  // otherwise anyone who can set a display email in some directory could take over that account ("nOAuth").
  //  • OpenID Connect: the provider must assert email_verified: true.
  //  • Entra, single tenant: the address comes from your own directory (UPN or mail), which your admins control.
  //  • Entra, multi-tenant: other tenants control their users' mail attributes, so require Microsoft's
  //    domain-ownership proof (the xms_edov optional claim) or a verified_primary_email claim.
  const multi = p.kind === 'entra' && MULTI_TENANT.includes(p.tenant);
  const email = String((p.kind === 'entra' && !multi ? claims.email || claims.preferred_username || claims.upn : multi ? [].concat(claims.verified_primary_email || [])[0] || (claims.xms_edov === true || claims.xms_edov === 'true' || claims.xms_edov === 1 ? claims.email : '') : claims.email) || '').trim().toLowerCase();
  if (p.kind === 'oidc' && claims.email_verified !== true && claims.email_verified !== 'true') throw bad('Your identity provider did not confirm that your email address is verified', 403);
  if (multi && !email) throw bad('Microsoft did not confirm that your organisation owns your email domain. Ask your admin to add the xms_edov optional claim to the app registration.', 403);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad('Your identity provider did not send an email address', 403);
  const allowed = jparse(p.allowed_domains, []);
  if (!domainOk(email, allowed)) { audit(email, 'sso.domain_refused', p.name, { ip }); throw bad(`Sign-in is limited to: ${allowed.join(', ')}`, 403); }
  const sub = String(claims.sub || claims.oid || '');
  if (!sub) throw bad('ID token has no subject', 401);
  const mapped = pickRole(claims, jparse(p.role_map, {}));

  let u = get('SELECT * FROM users WHERE sso_provider=? AND sso_sub=?', p.id, sub) || get('SELECT * FROM users WHERE email=?', email);
  if (u && u.sso_provider && (u.sso_provider !== p.id || u.sso_sub !== sub)) {
    audit(email, 'sso.identity_conflict', p.name, { ip }); throw bad('This account is linked to a different single sign-on identity. Ask an admin.', 403);
  }
  if (!u) {
    if (!p.auto_provision) { audit(email, 'sso.no_account', p.name, { ip }); throw bad('You do not have a GuardianAngel account yet. Ask an admin to add you.', 403); }
    const role = mapped || p.default_role;
    const uid = insertUser({ email, pw: '!sso', role, status: 'active', name: claims.name || '', sso_provider: p.id, sso_sub: sub });
    audit(email, 'sso.user_provisioned', uid, { provider: p.name, role, budget: registration().defaultBudget });
    u = get('SELECT * FROM users WHERE id=?', uid);
  } else {
    if (u.status === 'unverified') { run("UPDATE users SET status='active' WHERE id=?", u.id); u.status = 'active'; } // the IdP proved the address
    if (!u.sso_provider) { run('UPDATE users SET sso_provider=?, sso_sub=? WHERE id=?', p.id, sub, u.id); audit(email, 'sso.linked', u.id, { provider: p.name }); }
    if (mapped && mapped !== u.role && !(u.role === 'admin' && activeAdmins() <= 1)) {
      run('UPDATE users SET role=? WHERE id=?', mapped, u.id); audit('sso:' + p.name, 'user.role_synced', email, { from: u.role, to: mapped }); u.role = mapped;
    }
    if (claims.name && !u.name) run('UPDATE users SET name=? WHERE id=?', String(claims.name).slice(0, 80), u.id);
  }
  assertCanSignIn(u, ip);
  return createSession(u, ip, { via: 'sso:' + p.name, idpMfa: !!p.trust_mfa });
}
