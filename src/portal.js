// Self-service portal: every user sees their own budget, usage and trend, and can ask for more
// budget. Approvers (admin, security) decide; nobody approves their own request.
import { get, all, run, id, now, audit, tx } from './db.js';
import { roll, periodStart, periodEnd } from './gateway/budgets.js';
import { notify, approverEmails } from './mail.js';

const bad = (m, status = 400) => Object.assign(new Error(m), { status });
const DAY = 86400000;
const startOfUtcDay = (t) => { const d = new Date(t); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()); };

// Spend rows recorded before per-user attribution existed are matched through the keys the user owns.
const MINE = '(s.user_email=? OR (s.user_email IS NULL AND s.key_id IN (SELECT id FROM vkeys WHERE owner=?)))';

/** Spend so far, period end and a projection at the last-7-day pace. */
function outlook(email, budget, period) {
  const t = now();
  const ps = periodStart(period, t), pe = periodEnd(period, t);
  const spent = get(`SELECT COALESCE(SUM(s.cost),0) c FROM spend s WHERE ${MINE} AND s.ts>=?`, email, email, ps).c;
  const last7 = get(`SELECT COALESCE(SUM(s.cost),0) c FROM spend s WHERE ${MINE} AND s.ts>=?`, email, email, t - 7 * DAY).c;
  const perDay = last7 / 7;
  const projected = pe ? spent + perDay * ((pe - t) / DAY) : null;
  const runsOutAt = budget > 0 && perDay > 0 && spent < budget ? t + ((budget - spent) / perDay) * DAY : null;
  return { periodStart: ps, periodEnd: pe, spent, perDay, projected, perMonth: perDay * 30, runsOutAt: runsOutAt && (!pe || runsOutAt < pe) ? runsOutAt : null };
}

export function portal(s, days = 30) {
  const u = roll('user', get('SELECT * FROM users WHERE id=?', s.user_id));
  const team = u.team_id ? roll('team', get('SELECT id,name,budget,spent,budget_period,period_start FROM teams WHERE id=?', u.team_id)) : null;
  const keys = all('SELECT id,name,prefix,budget,spent,budget_period,period_start,models,profile,expires,team_id FROM vkeys WHERE owner=? AND revoked=0 ORDER BY created DESC', u.email).map((k) => roll('key', k));
  const from = startOfUtcDay(now()) - (days - 1) * DAY;
  const rows = all(`SELECT strftime('%Y-%m-%d', s.ts/1000, 'unixepoch') d, COUNT(*) n, COALESCE(SUM(s.cost),0) c, COALESCE(SUM(s.in_tok+s.out_tok),0) tok,
      SUM(CASE WHEN s.status<>200 AND s.blocked IS NOT NULL AND s.blocked<>'fallback' THEN 1 ELSE 0 END) blocked
    FROM spend s WHERE ${MINE} AND s.ts>=? AND (s.blocked IS NULL OR s.blocked<>'fallback') GROUP BY d ORDER BY d`, u.email, u.email, from);
  const byDay = new Map(rows.map((r) => [r.d, r]));
  const daily = Array.from({ length: days }, (_, i) => { const d = new Date(from + i * DAY).toISOString().slice(0, 10); const r = byDay.get(d); return { d, n: r?.n || 0, cost: r?.c || 0, tokens: r?.tok || 0, blocked: r?.blocked || 0 }; });
  const totals = daily.reduce((a, x) => ({ requests: a.requests + x.n, cost: a.cost + x.cost, tokens: a.tokens + x.tokens, blocked: a.blocked + x.blocked }), { requests: 0, cost: 0, tokens: 0, blocked: 0 });
  const prevCost = get(`SELECT COALESCE(SUM(s.cost),0) c FROM spend s WHERE ${MINE} AND s.ts>=? AND s.ts<?`, u.email, u.email, from - days * DAY, from).c;
  return {
    user: { email: u.email, name: u.name, role: u.role, budget: u.budget, spent: u.spent, period: u.budget_period, outlook: outlook(u.email, u.budget, u.budget_period || 'monthly') },
    team: team && { id: team.id, name: team.name, budget: team.budget, spent: team.spent, period: team.budget_period },
    keys: keys.map((k) => ({ id: k.id, name: k.name, prefix: k.prefix, budget: k.budget, spent: k.spent, period: k.budget_period, models: JSON.parse(k.models || '[]'), profile: k.profile, expires: k.expires, team_id: k.team_id })),
    days, daily, totals, previousCost: prevCost,
    byModel: all(`SELECT s.alias, COUNT(*) n, COALESCE(SUM(s.cost),0) cost, COALESCE(SUM(s.in_tok+s.out_tok),0) tokens FROM spend s WHERE ${MINE} AND s.ts>=? AND s.status=200 GROUP BY s.alias ORDER BY cost DESC`, u.email, u.email, from),
    recent: all(`SELECT s.ts, s.alias, s.cost, s.in_tok, s.out_tok, s.status, s.blocked, s.redactions, k.name key_name FROM spend s LEFT JOIN vkeys k ON k.id=s.key_id WHERE ${MINE} AND (s.blocked IS NULL OR s.blocked<>'fallback') ORDER BY s.id DESC LIMIT 20`, u.email, u.email),
    requests: all('SELECT * FROM budget_requests WHERE user_id=? ORDER BY created DESC LIMIT 30', u.id),
  };
}

// ---------------- budget requests ----------------
function target(s, scope, targetId) {
  if (scope === 'user') { const u = get('SELECT id,email,budget,budget_period FROM users WHERE id=?', s.user_id); return { id: u.id, name: u.email, budget: u.budget, period: u.budget_period }; }
  if (scope === 'key') { const k = get('SELECT id,name,budget,budget_period FROM vkeys WHERE id=? AND owner=? AND revoked=0', targetId, s.email); if (!k) throw bad('You can only ask about your own active keys', 403); return { id: k.id, name: k.name, budget: k.budget, period: k.budget_period }; }
  if (scope === 'team') { const u = get('SELECT team_id FROM users WHERE id=?', s.user_id); const t = u.team_id && get('SELECT id,name,budget,budget_period FROM teams WHERE id=?', u.team_id); if (!t || (targetId && targetId !== t.id)) throw bad('You can only ask about your own team', 403); return { id: t.id, name: t.name, budget: t.budget, period: t.budget_period }; }
  throw bad('scope must be user, key or team');
}

export function createRequest(s, body, publicUrl) {
  const scope = String(body.scope || 'user');
  const t = target(s, scope, body.target_id);
  const requested = Math.round((Number(body.requested) || 0) * 100) / 100;
  const reason = String(body.reason || '').trim();
  if (!(t.budget > 0)) throw bad('This budget has no limit, so there is nothing to raise');
  if (!(requested > t.budget)) throw bad(`Ask for more than the current ${t.budget.toFixed(2)} USD`);
  if (requested > 1_000_000) throw bad('That amount is too large');
  if (reason.length < 10 || reason.length > 1000) throw bad('Tell the approver why (10–1000 characters)');
  if (get("SELECT 1 FROM budget_requests WHERE scope=? AND target_id=? AND status='pending'", scope, t.id)) throw bad('There is already a pending request for this budget', 409);
  const rid = id('br_');
  run('INSERT INTO budget_requests(id,user_id,user_email,scope,target_id,target_name,current,requested,period,reason,status,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
    rid, s.user_id, s.email, scope, t.id, t.name, t.budget, requested, t.period || '', reason, 'pending', now());
  audit(s.email, 'budget_request.create', rid, { scope, target: t.name, current: t.budget, requested });
  notify(approverEmails().filter((e) => e !== s.email), `GuardianAngel: ${s.email} asks for more budget`,
    `${s.email} asks to raise the ${scope} budget "${t.name}" from ${t.budget.toFixed(2)} to ${requested.toFixed(2)} USD${t.period ? ' ' + t.period : ''}.\n\nReason: ${reason}\n\nReview it in Access → Requests: ${publicUrl}/app/#/access/requests\n`);
  return { id: rid };
}

export function cancelRequest(s, rid) {
  const r = get('SELECT * FROM budget_requests WHERE id=? AND user_id=?', rid, s.user_id);
  if (!r) throw bad('Request not found', 404);
  if (r.status !== 'pending') throw bad('Only pending requests can be withdrawn');
  run("UPDATE budget_requests SET status='cancelled', decided_at=? WHERE id=?", now(), rid);
  audit(s.email, 'budget_request.cancel', rid);
}

export function listRequests(status) {
  return all(`SELECT * FROM budget_requests ${status ? 'WHERE status=?' : ''} ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, created DESC LIMIT 200`, ...(status ? [status] : []));
}

const TABLE = { user: 'users', key: 'vkeys', team: 'teams' }; // fixed identifiers

export function decideRequest(s, rid, { decision, amount, note }, publicUrl) {
  const r = get('SELECT * FROM budget_requests WHERE id=?', rid); if (!r) throw bad('Request not found', 404);
  if (r.status !== 'pending') throw bad(`This request was already ${r.status}`, 409);
  if (r.user_id === s.user_id) throw bad('You cannot decide your own request — another approver must', 403);
  if (!['approve', 'deny'].includes(decision)) throw bad('decision must be approve or deny');
  const msg = String(note || '').trim().slice(0, 500);
  if (decision === 'deny') {
    if (!msg) throw bad('Give the requester a short reason when denying');
    run("UPDATE budget_requests SET status='denied', decided_by=?, decided_at=?, note=? WHERE id=?", s.email, now(), msg, rid);
    audit(s.email, 'budget_request.deny', rid, { requester: r.user_email, note: msg });
    notify(r.user_email, 'Your GuardianAngel budget request was declined', `Your request to raise "${r.target_name}" to ${r.requested.toFixed(2)} USD was declined by ${s.email}.\n\nReason: ${msg}\n\nSee My usage: ${publicUrl}/app/#/usage\n`);
    return { status: 'denied' };
  }
  const value = amount === undefined || amount === '' ? r.requested : Math.round(Number(amount) * 100) / 100;
  if (!(value > 0) || value > 1_000_000) throw bad('Approved amount must be a positive number');
  const row = get(`SELECT id FROM ${TABLE[r.scope]} WHERE id=?`, r.target_id);
  if (!row) throw bad('The budget this request is about no longer exists', 410);
  tx(() => {
    run(`UPDATE ${TABLE[r.scope]} SET budget=? WHERE id=?`, value, r.target_id);
    run("UPDATE budget_requests SET status='approved', approved_amount=?, decided_by=?, decided_at=?, note=? WHERE id=?", value, s.email, now(), msg, rid);
  });
  audit(s.email, 'budget_request.approve', rid, { requester: r.user_email, scope: r.scope, target: r.target_name, from: r.current, to: value });
  notify(r.user_email, 'Your GuardianAngel budget request was approved', `${s.email} approved your request: "${r.target_name}" now has a budget of ${value.toFixed(2)} USD${r.period ? ' ' + r.period : ''}.${msg ? '\n\nNote: ' + msg : ''}\n`);
  return { status: 'approved', amount: value };
}

export const pendingCounts = (canApprove, isAdmin) => ({
  budgetRequests: canApprove ? get("SELECT COUNT(*) c FROM budget_requests WHERE status='pending'").c : 0,
  registrations: isAdmin ? get("SELECT COUNT(*) c FROM users WHERE status='pending'").c : 0,
});
