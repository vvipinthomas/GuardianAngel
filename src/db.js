// SQLite storage (node:sqlite). Every query is a prepared statement with bound
// parameters — no string-built SQL anywhere (pre-auth SQL injection is a class of bug
// that has hit AI gateways in the wild).
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { sha256, sign, verify } from './crypto.js';

let db;
export function openDb(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  db = new DatabaseSync(path.join(dataDir, 'guardianangel.db'));
  db.exec(`
  PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
  CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL, role TEXT NOT NULL,
    totp_sealed TEXT, totp_on INTEGER DEFAULT 0, failed INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0, created INTEGER);
  CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL, mfa_ok INTEGER DEFAULT 0, expires INTEGER NOT NULL, ip TEXT);
  CREATE TABLE IF NOT EXISTS providers(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, base_url TEXT,
    key_sealed TEXT, extra TEXT DEFAULT '{}', region TEXT DEFAULT '', zero_retention INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created INTEGER);
  CREATE TABLE IF NOT EXISTS routes(id TEXT PRIMARY KEY, alias TEXT NOT NULL, provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    upstream TEXT NOT NULL, ord INTEGER DEFAULT 0, in_cost REAL DEFAULT 0, out_cost REAL DEFAULT 0, enabled INTEGER DEFAULT 1);
  CREATE TABLE IF NOT EXISTS vkeys(id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL, prefix TEXT, owner TEXT, team TEXT,
    models TEXT DEFAULT '[]', budget REAL DEFAULT 0, spent REAL DEFAULT 0, rpm INTEGER DEFAULT 60, tpm INTEGER DEFAULT 100000,
    mcp_tools TEXT DEFAULT '[]', profile TEXT DEFAULT 'strict', expires INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0, created INTEGER);
  CREATE TABLE IF NOT EXISTS spend(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, key_id TEXT, alias TEXT, provider TEXT, model TEXT,
    in_tok INTEGER, out_tok INTEGER, cost REAL, latency INTEGER, status INTEGER, redactions INTEGER DEFAULT 0, blocked TEXT, cache INTEGER DEFAULT 0);
  CREATE TABLE IF NOT EXISTS mcp_servers(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, url TEXT NOT NULL, auth_sealed TEXT,
    enabled INTEGER DEFAULT 1, status TEXT DEFAULT 'new', last_sync INTEGER, created INTEGER);
  CREATE TABLE IF NOT EXISTS mcp_tools(server_id TEXT NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE, name TEXT NOT NULL,
    description TEXT, schema TEXT, hash TEXT, pinned_hash TEXT, status TEXT DEFAULT 'pending', flags TEXT DEFAULT '[]', PRIMARY KEY(server_id,name));
  CREATE TABLE IF NOT EXISTS skills(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, body TEXT, version INTEGER DEFAULT 1, hash TEXT, created INTEGER);
  CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, role TEXT, description TEXT, model TEXT, system TEXT,
    skills TEXT DEFAULT '[]', tools TEXT DEFAULT '[]', max_steps INTEGER DEFAULT 8, budget REAL DEFAULT 1, spent REAL DEFAULT 0,
    enabled INTEGER DEFAULT 1, builtin INTEGER DEFAULT 0, created INTEGER);
  CREATE TABLE IF NOT EXISTS agent_runs(id TEXT PRIMARY KEY, agent_id TEXT, status TEXT, input TEXT, output TEXT, steps TEXT DEFAULT '[]',
    cost REAL DEFAULT 0, started INTEGER, ended INTEGER);
  CREATE TABLE IF NOT EXISTS repos(id TEXT PRIMARY KEY, name TEXT NOT NULL, forge TEXT NOT NULL, url TEXT NOT NULL, api_base TEXT, project TEXT,
    default_branch TEXT DEFAULT 'main', token_sealed TEXT, test_cmd TEXT, install_cmd TEXT, schedule TEXT DEFAULT 'manual', created INTEGER);
  CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE, status TEXT, stage TEXT,
    created INTEGER, updated INTEGER, summary TEXT DEFAULT '{}', report TEXT, report_sig TEXT);
  CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, job_id TEXT REFERENCES jobs(id) ON DELETE CASCADE, tool TEXT, rule TEXT, severity TEXT,
    title TEXT, file TEXT, line INTEGER, package TEXT, ecosystem TEXT, installed TEXT, fixed TEXT, cve TEXT, risk INTEGER DEFAULT 0,
    status TEXT DEFAULT 'open', fix TEXT, fingerprint TEXT);
  CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT, ts INTEGER, agent TEXT, level TEXT, msg TEXT);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, action TEXT, target TEXT, detail TEXT,
    prev TEXT, hash TEXT, sig TEXT);
  CREATE INDEX IF NOT EXISTS spend_ts ON spend(ts); CREATE INDEX IF NOT EXISTS ev_job ON events(job_id);
  CREATE INDEX IF NOT EXISTS find_job ON findings(job_id);
  CREATE TABLE IF NOT EXISTS teams(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT DEFAULT '', budget REAL DEFAULT 0, spent REAL DEFAULT 0,
    budget_period TEXT DEFAULT '', period_start INTEGER DEFAULT 0, models TEXT DEFAULT '[]', guardrails TEXT DEFAULT '[]', created INTEGER);
  CREATE TABLE IF NOT EXISTS guardrail_rules(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, pattern TEXT NOT NULL, action TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'input', default_on INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1, message TEXT DEFAULT '', created INTEGER);
  `);
  // Additive migrations for databases created by earlier versions. Table and column names are
  // constants from this file, never user input.
  const addCols = (table, defs) => {
    const have = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name));
    for (const [col, def] of Object.entries(defs)) if (!have.has(col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`); // nosemgrep: ga-js-child-process-exec — SQLite exec of constant DDL, not child_process
  };
  db.exec(`
  CREATE TABLE IF NOT EXISTS sso_providers(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, issuer TEXT NOT NULL, tenant TEXT DEFAULT '',
    client_id TEXT NOT NULL, secret_sealed TEXT, enabled INTEGER DEFAULT 1, allowed_domains TEXT DEFAULT '[]', auto_provision INTEGER DEFAULT 1,
    default_role TEXT DEFAULT 'developer', role_map TEXT DEFAULT '{}', trust_mfa INTEGER DEFAULT 1, created INTEGER);
  CREATE TABLE IF NOT EXISTS sso_states(state TEXT PRIMARY KEY, provider_id TEXT NOT NULL, nonce TEXT NOT NULL, verifier TEXT NOT NULL, browser TEXT NOT NULL, created INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, kind TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL, used INTEGER DEFAULT 0);
  CREATE TABLE IF NOT EXISTS budget_requests(id TEXT PRIMARY KEY, user_id TEXT, user_email TEXT NOT NULL, scope TEXT NOT NULL, target_id TEXT NOT NULL, target_name TEXT,
    current REAL DEFAULT 0, requested REAL NOT NULL, period TEXT DEFAULT '', reason TEXT, status TEXT DEFAULT 'pending', approved_amount REAL,
    decided_by TEXT, decided_at INTEGER, note TEXT, created INTEGER);
  CREATE INDEX IF NOT EXISTS breq_status ON budget_requests(status, created);
  `);
  addCols('sessions', { idp_mfa: 'INTEGER DEFAULT 0', via: "TEXT DEFAULT 'password'" });
  addCols('users', { status: "TEXT DEFAULT 'active'", sso_provider: 'TEXT', sso_sub: 'TEXT', name: "TEXT DEFAULT ''" });
  addCols('users', { totp_last: 'INTEGER DEFAULT 0' });
  addCols('users', { disabled: 'INTEGER DEFAULT 0', team_id: 'TEXT', budget: 'REAL DEFAULT 0', spent: 'REAL DEFAULT 0', budget_period: "TEXT DEFAULT ''", period_start: 'INTEGER DEFAULT 0', models: "TEXT DEFAULT '[]'" });
  addCols('vkeys', { team_id: 'TEXT', budget_period: "TEXT DEFAULT ''", period_start: 'INTEGER DEFAULT 0', guardrails: "TEXT DEFAULT '[]'" });
  addCols('spend', { user_email: 'TEXT', team_id: 'TEXT', guardrails: 'TEXT' });
  db.exec('CREATE INDEX IF NOT EXISTS spend_user ON spend(user_email, ts); CREATE INDEX IF NOT EXISTS spend_team ON spend(team_id, ts); CREATE INDEX IF NOT EXISTS spend_key ON spend(key_id, ts);');
  return db;
}

export const id = (p = '') => p + crypto.randomBytes(9).toString('base64url');
export const now = () => Date.now();
export function all(sql, ...a) { return db.prepare(sql).all(...a); }
export function get(sql, ...a) { return db.prepare(sql).get(...a); }
let writes = 0;
export const writeCount = () => writes;
export function run(sql, ...a) { writes++; return db.prepare(sql).run(...a); }
/** Consistent point-in-time copy of the whole database (safe while the app keeps running). */
export function backupTo(file) { fs.rmSync(file, { force: true }); db.prepare('VACUUM INTO ?').run(file); }
export function closeDb() { try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); db.close(); } catch {} }
export function tx(fn) { db.exec('BEGIN'); try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } }

export function setting(k, def = null) { const r = get('SELECT v FROM settings WHERE k=?', k); return r ? JSON.parse(r.v) : def; }
export function setSetting(k, v) { run('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', k, JSON.stringify(v)); }

// Tamper-evident audit log: SHA-256 hash chain, each link signed with ML-DSA-65.
export function audit(actor, action, target = '', detail = {}) {
  const prev = get('SELECT hash FROM audit ORDER BY id DESC LIMIT 1')?.hash || 'GENESIS';
  const ts = now();
  const d = JSON.stringify(detail);
  const hash = sha256([prev, ts, actor, action, target, d].join('|'));
  run('INSERT INTO audit(ts,actor,action,target,detail,prev,hash,sig) VALUES(?,?,?,?,?,?,?,?)', ts, actor, action, target, d, prev, hash, sign(hash));
}
export function verifyAudit() {
  let prev = 'GENESIS', n = 0;
  for (const r of db.prepare('SELECT * FROM audit ORDER BY id').iterate()) {
    const h = sha256([prev, r.ts, r.actor, r.action, r.target, r.detail].join('|'));
    if (r.prev !== prev || h !== r.hash || !verify(r.hash, r.sig)) return { ok: false, brokenAt: r.id, checked: n };
    prev = r.hash; n++;
  }
  return { ok: true, checked: n, head: prev };
}
export function event(job_id, agent, msg, level = 'info') {
  run('INSERT INTO events(job_id,ts,agent,level,msg) VALUES(?,?,?,?,?)', job_id, now(), agent, level, String(msg).slice(0, 4000));
}
