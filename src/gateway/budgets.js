// Budgets at three levels — virtual key, user (key owner) and team — each optionally resetting
// daily, weekly (Monday) or monthly, in UTC. A request must fit every level that has a budget.
// When a period rolls over (or the period setting changes), "spent" is recomputed from the
// spend ledger for the current period, so counters are always reconstructible from history.
import { get, run, now } from '../db.js';

export const BUDGET_PERIODS = ['', 'daily', 'weekly', 'monthly'];

export function periodStart(period, t = now()) {
  const d = new Date(t), y = d.getUTCFullYear(), m = d.getUTCMonth(), day = d.getUTCDate();
  if (period === 'daily') return Date.UTC(y, m, day);
  if (period === 'weekly') return Date.UTC(y, m, day - ((d.getUTCDay() + 6) % 7));
  if (period === 'monthly') return Date.UTC(y, m, 1);
  return 0;
}

/** First instant of the next period (exclusive end of the current one); 0 when the budget never resets. */
export function periodEnd(period, t = now()) {
  const s = new Date(periodStart(period, t)), y = s.getUTCFullYear(), m = s.getUTCMonth(), d = s.getUTCDate();
  if (period === 'daily') return Date.UTC(y, m, d + 1);
  if (period === 'weekly') return Date.UTC(y, m, d + 7);
  if (period === 'monthly') return Date.UTC(y, m + 1, 1);
  return 0;
}

// Fixed identifiers only: [table, spend column that attributes cost to this level, row lookup column].
const LEVELS = {
  key: ['vkeys', 'key_id', 'id'],
  user: ['users', 'user_email', 'email'],
  team: ['teams', 'team_id', 'id'],
};

/** Bring row.spent up to date for its budget period. Mutates and returns row. */
export function roll(level, row) {
  if (!row) return row;
  const [table, col, ref] = LEVELS[level];
  const ps = periodStart(row.budget_period || '');
  if ((row.period_start || 0) !== ps) {
    const spent = get(`SELECT COALESCE(SUM(cost),0) c FROM spend WHERE ${col}=? AND ts>=?`, row[ref], ps).c;
    run(`UPDATE ${table} SET spent=?, period_start=? WHERE id=?`, spent, ps, row.id);
    row.spent = spent; row.period_start = ps;
  }
  return row;
}

const err = (s, m, code) => Object.assign(new Error(m), { status: s, code });
const list = (s) => { try { const v = JSON.parse(s || '[]'); return Array.isArray(v) ? v : []; } catch { return []; } };
const periodLabel = (p) => (p ? ` (${p})` : '');

/**
 * Resolve who a request is billed to and enforce budgets and model allow-lists at every level.
 * Returns { userEmail, teamId, team, user, guardrails } for attribution and guardrail selection.
 */
export function enforceAccess(k, alias) {
  const isRealKey = typeof k.id === 'string' && k.id.startsWith('k_');
  const ownerEmail = k.owner || (String(k.id).startsWith('console:') ? String(k.id).slice(8) : null);
  const user = ownerEmail ? get('SELECT * FROM users WHERE email=?', ownerEmail) : null;
  if (user?.disabled) throw err(403, 'The owner of this key is disabled', 'user_disabled');
  const teamId = k.team_id || user?.team_id || null;
  const team = teamId ? get('SELECT * FROM teams WHERE id=?', teamId) : null;

  if (alias) {
    for (const [what, models] of [['key', list(k.models)], ['user', list(user?.models)], ['team', list(team?.models)]]) {
      if (models.length && !models.includes(alias)) throw err(403, `This ${what} may not use model "${alias}"`, 'model_not_allowed');
    }
  }
  if (isRealKey) {
    roll('key', k);
    if (k.budget > 0 && k.spent >= k.budget) throw err(402, `Budget exhausted for this key${periodLabel(k.budget_period)}`, 'budget_exceeded');
  } else if (k.budget > 0 && k.spent >= k.budget) throw err(402, 'Budget exhausted', 'budget_exceeded');
  if (user) { roll('user', user); if (user.budget > 0 && user.spent >= user.budget) throw err(402, `Budget exhausted for user ${user.email}${periodLabel(user.budget_period)}`, 'budget_exceeded'); }
  if (team) { roll('team', team); if (team.budget > 0 && team.spent >= team.budget) throw err(402, `Budget exhausted for team ${team.name}${periodLabel(team.budget_period)}`, 'budget_exceeded'); }
  return { userEmail: user?.email || null, teamId: team?.id || null, user, team, guardrails: [...new Set([...list(k.guardrails), ...list(team?.guardrails)])] };
}

/** Model aliases a key may list, after key, user and team allow-lists. */
export function allowedBy(k) {
  const user = k.owner ? get('SELECT models, team_id FROM users WHERE email=?', k.owner) : null;
  const teamId = k.team_id || user?.team_id;
  const team = teamId ? get('SELECT models FROM teams WHERE id=?', teamId) : null;
  return [list(k.models), list(user?.models), list(team?.models)].filter((l) => l.length);
}

/** Add cost to the user and team counters (keys and agents are charged by the router). */
export function charge(scope, cost) {
  if (!cost || !scope) return;
  if (scope.userEmail) run('UPDATE users SET spent=spent+? WHERE email=?', cost, scope.userEmail);
  if (scope.teamId) run('UPDATE teams SET spent=spent+? WHERE id=?', cost, scope.teamId);
}

/** Validate a budget input pair. */
export function budgetFields(body, cur = {}) {
  const budget = body.budget !== undefined ? Math.max(0, Number(body.budget) || 0) : (cur.budget ?? 0);
  const period = body.budget_period !== undefined ? String(body.budget_period || '') : (cur.budget_period ?? '');
  if (!BUDGET_PERIODS.includes(period)) throw err(400, 'budget_period must be daily, weekly, monthly or empty');
  return { budget, budget_period: period };
}
