// Personal-information lifecycle, for PIPEDA (principles 4.5 limiting retention and 4.9 individual access) and Quebec
// Law 25 (access, de-indexing and destruction once the purpose is served).
//  • Retention: gateway usage records, agent runs, job logs, decided budget requests and expired tokens/sessions are
//    deleted once older than the security policy's retentionDays.
//  • Access: an export of everything GuardianAngel holds about one person (no secrets, no key hashes).
//  • Erasure: when an account is deleted, its email is replaced by a pseudonym in the records that are kept.
// The audit log is deliberately excluded from both: it is the accountability record (who did what, when), its entries
// are hash-chained and signed, and removing or editing any of them would break the proof that nothing was altered.
import { all, get, run, now, audit, tx } from './db.js';
import { sha256 } from './crypto.js';
import { security } from './security.js';

const DAY = 86400000;

/** Delete records past the retention period. Returns the number of rows removed per table. */
export function purgeExpired(actor = 'system') {
  const days = security().retentionDays;
  const removed = {};
  const del = (name, sql, ...a) => { const n = run(sql, ...a).changes; if (n) removed[name] = (removed[name] || 0) + n; };
  tx(() => {
    del('sessions', 'DELETE FROM sessions WHERE expires<?', now());
    del('tokens', 'DELETE FROM tokens WHERE expires<?', now());
    del('sso_states', 'DELETE FROM sso_states WHERE created<?', now() - 600000);
    if (days > 0) {
      const cut = now() - days * DAY;
      del('spend', 'DELETE FROM spend WHERE ts<?', cut);
      del('agent_runs', "DELETE FROM agent_runs WHERE started<? AND status<>'running'", cut);
      del('events', 'DELETE FROM events WHERE ts<?', cut);
      del('budget_requests', "DELETE FROM budget_requests WHERE status<>'pending' AND COALESCE(decided_at, created)<?", cut);
    }
  });
  if (Object.keys(removed).some((k) => !['sessions', 'tokens', 'sso_states'].includes(k))) audit(actor, 'privacy.retention_purge', '', { retentionDays: days, removed });
  return removed;
}

let timer = null;
/** Purge now and then every 6 hours. */
export function scheduleRetention() {
  if (timer) return;
  try { purgeExpired(); } catch (e) { console.error('retention purge failed', e); }
  timer = setInterval(() => { try { purgeExpired(); } catch (e) { console.error('retention purge failed', e); } }, 6 * 3600 * 1000);
  timer.unref();
}

/** A stable pseudonym for a deleted person's email, so totals stay correct without identifying them. */
export const pseudonym = (email) => 'deleted-user-' + sha256('ga-erasure:' + String(email).toLowerCase()).slice(0, 12);

/** Replace a deleted account's email everywhere it is kept for reporting (spend, keys, budget requests). */
export function anonymiseUser(email) {
  const p = pseudonym(email); const n = {};
  tx(() => {
    n.spend = run('UPDATE spend SET user_email=? WHERE user_email=?', p, email).changes;
    n.keys = run('UPDATE vkeys SET owner=? WHERE owner=?', p, email).changes;
    n.budgetRequests = run('UPDATE budget_requests SET user_email=?, user_id=NULL WHERE user_email=?', p, email).changes;
  });
  return { pseudonym: p, ...n };
}

/** Everything held about one person (individual access request). Secrets, hashes and sealed values are left out. */
export function exportUser(uid) {
  const u = get('SELECT id,email,name,role,status,disabled,team_id,budget,spent,budget_period,models,totp_on,sso_provider,created FROM users WHERE id=?', uid);
  if (!u) throw Object.assign(new Error('User not found'), { status: 404 });
  return {
    format: 'guardianangel-personal-data/1', generated: new Date().toISOString(),
    note: 'Personal information GuardianAngel holds about this person. Prompts and replies sent through the AI gateway are not stored; usage records keep only counts, cost and model. Audit entries are kept for accountability and cannot be altered.',
    account: { ...u, models: JSON.parse(u.models || '[]'), mfaEnabled: !!u.totp_on, totp_on: undefined, sso: u.sso_provider ? get('SELECT name FROM sso_providers WHERE id=?', u.sso_provider)?.name || u.sso_provider : null, sso_provider: undefined },
    team: u.team_id ? get('SELECT id,name FROM teams WHERE id=?', u.team_id) : null,
    keys: all('SELECT id,name,prefix,models,budget,spent,budget_period,profile,expires,revoked,created FROM vkeys WHERE owner=?', u.email),
    sessions: all('SELECT expires, ip, via FROM sessions WHERE user_id=?', u.id),
    usage: all('SELECT ts,key_id,alias,provider,model,in_tok,out_tok,cost,status,redactions,blocked FROM spend WHERE user_email=? ORDER BY ts DESC LIMIT 100000', u.email),
    budgetRequests: all('SELECT id,scope,target_name,current,requested,period,reason,status,approved_amount,decided_by,decided_at,note,created FROM budget_requests WHERE user_email=?', u.email),
    auditEntries: all('SELECT ts,actor,action,target,detail FROM audit WHERE actor=? OR target=? ORDER BY id DESC LIMIT 100000', u.email, u.email),
  };
}
