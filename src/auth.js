// Console auth: scrypt passwords, mandatory TOTP MFA for admins, server-side sessions,
// CSRF token on every state-changing request, lockout after repeated failures, RBAC.
// No default admin credentials exist: the first admin is created by a one-time
// bootstrap token printed to the server log (fixes the "default master key" class).
import { get, all, run, id, now, audit, setting, setSetting, tx } from './db.js';
import { hashPassword, checkPassword, randomToken, sha256, seal, open, newTotpSecret, totpStep, hashKey } from './crypto.js';
import { security } from './security.js';
import { budgetFields } from './gateway/budgets.js';
import { anonymiseUser } from './privacy.js';

export const ROLES = {
  admin: ['*'],
  security: ['read', 'gateway', 'mcp', 'agents', 'harness', 'approve'],
  developer: ['read', 'keys:own', 'agents:run', 'harness:run'],
  auditor: ['read', 'audit'],
};
export function can(role, perm) {
  const p = ROLES[role] || [];
  return p.includes('*') || p.includes(perm) || p.includes(perm.split(':')[0]);
}

export const sessionMs = () => security().sessionHours * 3600 * 1000;
/** Whether this user must have TOTP turned on before using the console. */
export const mfaRequiredFor = (u) => u.role === 'admin' || security().mfaForAll;

export function bootstrapToken() {
  if (get('SELECT COUNT(*) c FROM users').c > 0) return null;
  let t = setting('bootstrap_hash');
  if (t) return null; // already issued; reissue only via restart with env GA_RESET_BOOTSTRAP
  const token = randomToken(24);
  setSetting('bootstrap_hash', sha256(token));
  return token;
}
export function resetBootstrap() { setSetting('bootstrap_hash', null); }

export function createFirstAdmin({ token, email, password }) {
  const h = setting('bootstrap_hash');
  if (!h || get('SELECT COUNT(*) c FROM users').c > 0) throw httpErr(409, 'Already initialised');
  if (sha256(String(token || '')) !== h) throw httpErr(403, 'Invalid bootstrap token');
  validatePassword(password);
  const uid = id('u_');
  run('INSERT INTO users(id,email,pw,role,created) VALUES(?,?,?,?,?)', uid, normEmail(email), hashPassword(password), 'admin', now());
  setSetting('bootstrap_hash', null);
  audit(email, 'bootstrap.admin_created', uid);
  return uid;
}

const modelList = (v) => JSON.stringify((Array.isArray(v) ? v : String(v || '').split(',')).map((s) => String(s).trim()).filter(Boolean));
function teamRef(team_id) {
  if (!team_id) return null;
  if (!get('SELECT 1 FROM teams WHERE id=?', team_id)) throw httpErr(400, 'Unknown team');
  return team_id;
}

export function createUser(actor, body) {
  const { email, password, role } = body;
  if (!ROLES[role]) throw httpErr(400, 'Unknown role');
  validatePassword(password);
  const e = normEmail(email);
  if (get('SELECT 1 FROM users WHERE email=?', e)) throw httpErr(409, 'A user with this email already exists');
  const b = budgetFields(body);
  const uid = id('u_');
  run('INSERT INTO users(id,email,pw,role,team_id,budget,budget_period,models,created) VALUES(?,?,?,?,?,?,?,?,?)', uid, e, hashPassword(password), role, teamRef(body.team_id), b.budget, b.budget_period, modelList(body.models), now());
  audit(actor, 'user.create', uid, { email: e, role, team_id: body.team_id || null, budget: b.budget, budget_period: b.budget_period });
  return uid;
}

export const activeAdmins = () => get("SELECT COUNT(*) c FROM users WHERE role='admin' AND disabled=0 AND status='active'").c;

export function listUsers() {
  return all(`SELECT u.id, u.email, u.name, u.role, u.status, u.totp_on, u.disabled, u.team_id, t.name team, u.budget, u.spent, u.budget_period, u.period_start, u.models, u.created, u.locked_until,
    (SELECT p.name FROM sso_providers p WHERE p.id=u.sso_provider) sso, u.pw LIKE 'scrypt$%' has_password,
    (SELECT COUNT(*) FROM vkeys k WHERE k.owner=u.email AND k.revoked=0) keys FROM users u LEFT JOIN teams t ON t.id=u.team_id ORDER BY u.created`);
}

/** Admin edit: role, enable/disable, team, budget, model allow-list. Guards against locking out the last admin. */
export function updateUser(actor, actorId, uid, body) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw httpErr(404, 'User not found');
  const role = body.role !== undefined ? body.role : u.role;
  if (!ROLES[role]) throw httpErr(400, 'Unknown role');
  const disabled = body.disabled !== undefined ? (body.disabled ? 1 : 0) : u.disabled;
  if (uid === actorId && (role !== u.role || disabled)) throw httpErr(400, 'You cannot change your own role or disable yourself — ask another admin');
  if (u.role === 'admin' && !u.disabled && (role !== 'admin' || disabled) && activeAdmins() <= 1) throw httpErr(400, 'This is the last active admin. Make someone else an admin first.');
  const b = budgetFields(body, u);
  const team_id = body.team_id !== undefined ? teamRef(body.team_id) : u.team_id;
  const models = body.models !== undefined ? modelList(body.models) : u.models;
  const periodChanged = b.budget_period !== u.budget_period;
  tx(() => {
    run('UPDATE users SET role=?, disabled=?, team_id=?, budget=?, budget_period=?, models=?, period_start=? WHERE id=?', role, disabled, team_id, b.budget, b.budget_period, models, periodChanged ? -1 : u.period_start, uid);
    if (disabled && !u.disabled) run('DELETE FROM sessions WHERE user_id=?', uid);
    if (role !== u.role) run('DELETE FROM sessions WHERE user_id=?', uid);
  });
  audit(actor, 'user.update', u.email, { role, disabled: !!disabled, team_id, budget: b.budget, budget_period: b.budget_period, models: JSON.parse(models) });
}

export function setUserPassword(actor, uid, password) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw httpErr(404, 'User not found');
  validatePassword(password);
  tx(() => { run('UPDATE users SET pw=?, failed=0, locked_until=0 WHERE id=?', hashPassword(password), uid); run('DELETE FROM sessions WHERE user_id=?', uid); });
  audit(actor, 'user.password_reset', u.email);
}

export function changeOwnPassword(s, current, password) {
  const u = get('SELECT * FROM users WHERE id=?', s.user_id);
  if (!checkPassword(String(current || ''), u.pw)) throw httpErr(400, 'Current password is wrong');
  validatePassword(password);
  tx(() => { run('UPDATE users SET pw=? WHERE id=?', hashPassword(password), u.id); run('DELETE FROM sessions WHERE user_id=? AND id<>?', u.id, s.id); });
  audit(u.email, 'auth.password_changed', u.id);
}

export function resetUserMfa(actor, uid) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw httpErr(404, 'User not found');
  tx(() => { run('UPDATE users SET totp_on=0, totp_sealed=NULL, totp_last=0 WHERE id=?', uid); run('DELETE FROM sessions WHERE user_id=?', uid); });
  audit(actor, 'user.mfa_reset', u.email);
}

export function unlockUser(actor, uid) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw httpErr(404, 'User not found');
  run('UPDATE users SET failed=0, locked_until=0 WHERE id=?', uid);
  audit(actor, 'user.unlock', u.email);
}

/** Delete a user: their sessions go with them and every key they own is revoked. */
export function deleteUser(actor, actorId, uid) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw httpErr(404, 'User not found');
  if (uid === actorId) throw httpErr(400, 'You cannot delete your own account');
  if (u.role === 'admin' && !u.disabled && activeAdmins() <= 1) throw httpErr(400, 'This is the last active admin');
  let revoked = 0;
  tx(() => { revoked = run('UPDATE vkeys SET revoked=1 WHERE owner=? AND revoked=0', u.email).changes; run('DELETE FROM users WHERE id=?', uid); });
  const anon = anonymiseUser(u.email); // erasure: usage records keep totals under a pseudonym
  audit(actor, 'user.delete', u.email, { keysRevoked: revoked, pseudonym: anon.pseudonym });
  return { keysRevoked: revoked, pseudonym: anon.pseudonym };
}

function validatePassword(p) {
  const min = security().passwordMinLength;
  if (typeof p !== 'string' || p.length < min) throw httpErr(400, `Password must be at least ${min} characters`);
  if (p.length > 1024) throw httpErr(400, 'Password is too long');
}
const normEmail = (e) => {
  const s = String(e || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s)) throw httpErr(400, 'Valid email required');
  return s;
};

export function login({ email, password }, ip) {
  const u = get('SELECT * FROM users WHERE email=?', String(email || '').trim().toLowerCase());
  const fail = () => { audit(String(email), 'auth.login_failed', '', { ip }); return httpErr(401, 'Invalid email or password'); };
  if (!u) { hashPassword('timing-equaliser-xx'); throw fail(); }
  if (u.locked_until > now()) throw httpErr(429, 'Account temporarily locked. Try again later.');
  const pol = security();
  if (!checkPassword(String(password || ''), u.pw)) {
    const f = u.failed + 1;
    run('UPDATE users SET failed=?, locked_until=? WHERE id=?', f, f >= pol.lockoutAttempts ? now() + pol.lockoutMinutes * 60000 : 0, u.id);
    throw fail();
  }
  assertCanSignIn(u, ip);
  run('UPDATE users SET failed=0 WHERE id=?', u.id);
  return createSession(u, ip, { via: 'password' });
}

/** Account state gate shared by password and SSO sign-in. */
export function assertCanSignIn(u, ip) {
  if (u.disabled) { audit(u.email, 'auth.login_disabled', u.id, { ip }); throw httpErr(403, 'This account is disabled. Ask an admin to re-enable it.'); }
  if (u.status === 'unverified') throw httpErr(403, 'Confirm your email address first — check your inbox for the link.');
  if (u.status === 'pending') throw httpErr(403, 'Your account is waiting for an admin to approve it.');
}

/**
 * Start a console session. idpMfa=true means the identity provider already performed strong
 * authentication (an SSO provider the admin marked as trusted for MFA), so local TOTP is not asked.
 */
export function createSession(u, ip, { via = 'password', idpMfa = false } = {}) {
  const sid = randomToken(32), csrf = randomToken(24);
  const mfaOk = idpMfa || !u.totp_on ? 1 : 0;
  run('INSERT INTO sessions(id,user_id,csrf,mfa_ok,expires,ip,idp_mfa,via) VALUES(?,?,?,?,?,?,?,?)', sha256(sid), u.id, csrf, mfaOk, now() + sessionMs(), ip, idpMfa ? 1 : 0, via);
  audit(u.email, 'auth.login', u.id, { ip, via, mfa_pending: !mfaOk, idp_mfa: idpMfa });
  return { sid, csrf, mfaRequired: !mfaOk, mustEnrollMfa: !idpMfa && !u.totp_on && mfaRequiredFor(u) };
}

export function sessionFrom(req) {
  const m = /(?:^|;\s*)ga_sid=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  const s = get('SELECT s.*, u.email, u.role, u.totp_on, u.disabled, u.status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?', sha256(m[1]));
  if (!s || s.expires < now() || s.disabled || s.status !== 'active') return null;
  return s;
}
/** Whether this session still has to set up local TOTP before using the console. */
export const needsMfaEnrollment = (s) => !s.totp_on && !s.idp_mfa && mfaRequiredFor(s);
export function logout(s) { if (s) run('DELETE FROM sessions WHERE id=?', s.id); }

/** Accept a TOTP code once: a code (or an older one) that was already used cannot be replayed. */
function useTotp(u, code, status, msg) {
  const step = u.totp_sealed ? totpStep(open(u.totp_sealed, 'totp:' + u.id), code) : -1;
  if (step < 0 || step <= (u.totp_last || 0)) throw httpErr(status, msg);
  run('UPDATE users SET totp_last=? WHERE id=?', step, u.id);
}
export function mfaVerify(s, code) {
  const u = get('SELECT * FROM users WHERE id=?', s.user_id);
  useTotp(u, code, 401, 'Invalid code');
  run('UPDATE sessions SET mfa_ok=1 WHERE id=?', s.id);
  audit(u.email, 'auth.mfa_ok', u.id);
}
export function mfaEnrollStart(s) {
  const secret = newTotpSecret();
  run('UPDATE users SET totp_sealed=?, totp_last=0 WHERE id=?', seal(secret, 'totp:' + s.user_id), s.user_id);
  return { secret, otpauth: `otpauth://totp/GuardianAngel:${encodeURIComponent(s.email)}?secret=${secret}&issuer=GuardianAngel` };
}
export function mfaEnrollConfirm(s, code) {
  const u = get('SELECT * FROM users WHERE id=?', s.user_id);
  useTotp(u, code, 400, 'Code did not match');
  run('UPDATE users SET totp_on=1 WHERE id=?', u.id);
  run('UPDATE sessions SET mfa_ok=1 WHERE id=?', s.id);
  audit(u.email, 'auth.mfa_enrolled', u.id);
}

// Virtual keys for the AI gateway / MCP gateway (OpenAI-style "Bearer sk-ga-...").
export function vkeyFrom(req) {
  const h = req.headers.authorization || '';
  const tok = h.startsWith('Bearer ') ? h.slice(7).trim() : (req.headers['x-api-key'] || '');
  if (!tok || !tok.startsWith('sk-ga-')) return null;
  const k = get('SELECT * FROM vkeys WHERE key_hash=?', hashKey(tok));
  if (!k || k.revoked || (k.expires && k.expires < now())) return null;
  const owner = k.owner && get('SELECT disabled, status FROM users WHERE email=?', k.owner);
  if (owner && (owner.disabled || owner.status !== 'active')) return null; // disabled or unapproved owner → all their keys stop
  return k;
}

export function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }
