// Self-service accounts: email registration (verified by a link and/or approved by an admin),
// forgot-password links, and the defaults every new account gets (role, team, budget) —
// whether it arrives by registration or by SSO auto-provisioning.
// Responses never reveal whether an email address already has an account.
import { get, run, id, now, audit, setting, setSetting, tx } from './db.js';
import { hashPassword, randomToken, sha256 } from './crypto.js';
import { security } from './security.js';
import { BUDGET_PERIODS } from './gateway/budgets.js';
import { smtpReady, notify, adminEmails } from './mail.js';

export const SELF_SERVICE_ROLES = ['developer', 'auditor'];
export const REG_DEFAULTS = { enabled: false, allowedDomains: [], verifyEmail: true, adminApproval: false, defaultRole: 'developer', defaultTeamId: null, defaultBudget: 10, defaultBudgetPeriod: 'monthly' };
export const registration = () => ({ ...REG_DEFAULTS, ...(setting('registration') || {}) });

const bad = (m, status = 400) => Object.assign(new Error(m), { status });
const domains = (v) => (Array.isArray(v) ? v : String(v || '').split(/[\s,]+/)).map((d) => String(d).trim().toLowerCase().replace(/^@/, '')).filter(Boolean);
export const domainOk = (email, list) => !list.length || list.includes(String(email).split('@')[1]);

export function updateRegistration(body) {
  const v = { ...registration() };
  if (body.enabled !== undefined) v.enabled = !!body.enabled;
  if (body.verifyEmail !== undefined) v.verifyEmail = !!body.verifyEmail;
  if (body.adminApproval !== undefined) v.adminApproval = !!body.adminApproval;
  if (body.allowedDomains !== undefined) { v.allowedDomains = domains(body.allowedDomains); if (v.allowedDomains.some((d) => !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d))) throw bad('Allowed domains must look like example.com'); }
  if (body.defaultRole !== undefined) { if (!SELF_SERVICE_ROLES.includes(body.defaultRole)) throw bad('New accounts can start as developer or auditor only'); v.defaultRole = body.defaultRole; }
  if (body.defaultTeamId !== undefined) { v.defaultTeamId = body.defaultTeamId || null; if (v.defaultTeamId && !get('SELECT 1 FROM teams WHERE id=?', v.defaultTeamId)) throw bad('Unknown team'); }
  if (body.defaultBudget !== undefined) v.defaultBudget = Math.max(0, Number(body.defaultBudget) || 0);
  if (body.defaultBudgetPeriod !== undefined) { if (!BUDGET_PERIODS.includes(body.defaultBudgetPeriod)) throw bad('Unknown budget period'); v.defaultBudgetPeriod = body.defaultBudgetPeriod; }
  if (v.enabled && !v.verifyEmail && !v.adminApproval) throw bad('Self-registration needs email verification, admin approval, or both — otherwise anyone could create an account');
  if (v.enabled && v.verifyEmail && !smtpReady()) throw bad('Email verification needs an SMTP server — set up Email first, or use admin approval only');
  setSetting('registration', v);
  return v;
}

/** Insert a new account with the onboarding defaults. pw may be '!sso' for SSO-only users. */
export function insertUser({ email, pw, role, status = 'active', name = '', sso_provider = null, sso_sub = null }) {
  const r = registration();
  const uid = id('u_');
  run('INSERT INTO users(id,email,pw,role,status,name,sso_provider,sso_sub,team_id,budget,budget_period,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
    uid, email, pw, role, status, String(name || '').slice(0, 80), sso_provider, sso_sub,
    r.defaultTeamId && get('SELECT 1 FROM teams WHERE id=?', r.defaultTeamId) ? r.defaultTeamId : null, r.defaultBudget, r.defaultBudgetPeriod, now());
  return uid;
}

function issueToken(kind, userId, ttlMs) {
  const t = randomToken(32);
  run('DELETE FROM tokens WHERE (user_id=? AND kind=?) OR expires<?', userId, kind, now());
  run('INSERT INTO tokens(hash,kind,user_id,expires) VALUES(?,?,?,?)', sha256(t), kind, userId, now() + ttlMs);
  return t;
}
function useToken(kind, t) {
  const row = get('SELECT * FROM tokens WHERE hash=? AND kind=?', sha256(String(t || '')), kind);
  if (!row || row.used || row.expires < now()) throw bad('This link is invalid or has expired. Ask for a new one.');
  run('UPDATE tokens SET used=1 WHERE hash=?', row.hash);
  return row;
}

function sendVerification(u, publicUrl) {
  const t = issueToken('verify', u.id, 24 * 3600 * 1000);
  notify(u.email, 'Confirm your GuardianAngel account', `Hello,\n\nConfirm your email address to finish creating your GuardianAngel account:\n\n${publicUrl}/api/register/verify?token=${t}\n\nThe link works once and expires in 24 hours. If you did not ask for this, ignore this email.\n`);
}
function tellAdminsPending(email, publicUrl) {
  notify(adminEmails(), 'GuardianAngel: account waiting for approval', `${email} registered and is waiting for approval.\n\nReview it in Access → Users: ${publicUrl}/app/#/access/users\n`);
}

/** Public sign-up. The reply depends only on settings, never on whether the address exists. */
export function register({ email, password, name }, publicUrl) {
  const r = registration();
  if (!r.enabled) throw bad('Self-registration is turned off. Ask an admin for an account.', 403);
  const e = String(email || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) || e.length > 254) throw bad('Valid email required');
  if (!domainOk(e, r.allowedDomains)) throw bad(`Registration is limited to: ${r.allowedDomains.join(', ')}`, 403);
  const min = security().passwordMinLength;
  if (typeof password !== 'string' || password.length < min || password.length > 1024) throw bad(`Password must be at least ${min} characters`);
  const next = r.verifyEmail ? 'check-email' : 'await-approval';
  const ex = get('SELECT * FROM users WHERE email=?', e);
  if (ex) { if (ex.status === 'unverified' && r.verifyEmail) sendVerification(ex, publicUrl); return { next }; }
  const uid = insertUser({ email: e, pw: hashPassword(password), role: r.defaultRole, status: r.verifyEmail ? 'unverified' : 'pending', name });
  audit(e, 'user.register', uid, { verifyEmail: r.verifyEmail, adminApproval: r.adminApproval });
  if (r.verifyEmail) sendVerification({ id: uid, email: e }, publicUrl); else tellAdminsPending(e, publicUrl);
  return { next };
}

export function verifyEmail(token, publicUrl) {
  const t = useToken('verify', token);
  const u = get('SELECT * FROM users WHERE id=?', t.user_id);
  if (!u) throw bad('Account not found');
  if (u.status !== 'unverified') return u.status;
  const status = registration().adminApproval ? 'pending' : 'active';
  run('UPDATE users SET status=? WHERE id=?', status, u.id);
  audit(u.email, 'user.email_verified', u.id, { status });
  if (status === 'pending') tellAdminsPending(u.email, publicUrl);
  return status;
}

export function approveUser(actor, uid, publicUrl) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw bad('User not found', 404);
  if (u.status === 'active') return;
  run("UPDATE users SET status='active' WHERE id=?", uid);
  audit(actor, 'user.approve', u.email, { was: u.status });
  notify(u.email, 'Your GuardianAngel account is ready', `An admin approved your account. Sign in at ${publicUrl}/app/\n`);
}
export function rejectUser(actor, uid) {
  const u = get('SELECT * FROM users WHERE id=?', uid); if (!u) throw bad('User not found', 404);
  if (u.status === 'active') throw bad('Only pending registrations can be rejected — disable or delete active users instead');
  run('DELETE FROM users WHERE id=?', uid);
  audit(actor, 'user.reject', u.email);
}

/** Always succeeds from the caller's point of view; emails a link only to active password accounts. */
export function forgotPassword(email, publicUrl) {
  if (!smtpReady()) throw bad('Password reset by email is not available. Ask an admin to reset your password.', 503);
  const u = get('SELECT * FROM users WHERE email=?', String(email || '').trim().toLowerCase());
  if (u && !u.disabled && u.status === 'active' && String(u.pw).startsWith('scrypt$')) {
    const t = issueToken('reset', u.id, 3600 * 1000);
    notify(u.email, 'Reset your GuardianAngel password', `Someone asked to reset the password for ${u.email}.\n\nChoose a new password here (works once, expires in 1 hour):\n\n${publicUrl}/app/?reset=${t}\n\nIf it was not you, ignore this email — your password stays the same.\n`);
    audit(u.email, 'auth.password_reset_requested', u.id);
  }
  return { ok: true };
}
export function resetPassword(token, password) {
  const min = security().passwordMinLength;
  if (typeof password !== 'string' || password.length < min || password.length > 1024) throw bad(`Password must be at least ${min} characters`);
  const t = useToken('reset', token);
  const u = get('SELECT * FROM users WHERE id=?', t.user_id); if (!u) throw bad('Account not found');
  tx(() => { run('UPDATE users SET pw=?, failed=0, locked_until=0 WHERE id=?', hashPassword(password), u.id); run('DELETE FROM sessions WHERE user_id=?', u.id); });
  audit(u.email, 'auth.password_reset', u.id);
}
