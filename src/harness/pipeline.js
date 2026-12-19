// The GuardianAngel crew pipeline:
//   Scout → Verifier(baseline) → Sentinel(scan) → Triage → Medic(fix units) →
//   Verifier(batch-then-bisect) → Herald(PR/MR)
// Batch-then-bisect is what makes legacy apps fast to fix: all fixes are tried together in
// ONE test run; only if that fails does the Verifier split the batch in halves to isolate the
// breaking fix(es) — O(k·log n) test runs instead of n, and breaking fixes are dropped, not shipped.
import fs from 'node:fs';
import path from 'node:path';
import { get, all, run, id, now, audit, event, setting } from '../db.js';
import { open, sign, sha256 } from '../crypto.js';
import { syncWorktree, commitAndPush, openChangeRequest, sh } from './forge.js';
import { scanAll, riskScore } from './scanners.js';
import { recon, featureInventory, runBehaviour, compare, execMode, setWorkRoot } from './baseline.js';
import { planFixes, postApply } from './fixer.js';
import { ask, killed } from '../agents/runtime.js';

let DATA = './data', WORK = './data/work';
/** Data dir for patches; work dir (shared with the isolated runner) for repository worktrees. */
export function setDataDir(d, work = process.env.GA_WORK_DIR || path.join(d, 'work')) { DATA = d; WORK = path.resolve(work); setWorkRoot(WORK); }
export const workDir = () => WORK;
const queue = []; let active = 0;
const listeners = new Set();
export const onJobEvent = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };

function log(job, agent, msg, level = 'info') { event(job, agent, msg, level); for (const l of listeners) try { l({ job, agent, msg, level, ts: now() }); } catch {} }
function stage(job, s) { run('UPDATE jobs SET stage=?, updated=? WHERE id=?', s, now(), job); for (const l of listeners) try { l({ job, stage: s }); } catch {} }
function setSummary(job, patch) { const cur = JSON.parse(get('SELECT summary FROM jobs WHERE id=?', job).summary || '{}'); run('UPDATE jobs SET summary=?, updated=? WHERE id=?', JSON.stringify({ ...cur, ...patch }), now(), job); }

export function enqueue(actor, repoId, { mode = 'fix', trigger = 'manual' } = {}) {
  if (!get('SELECT 1 FROM repos WHERE id=?', repoId)) throw Object.assign(new Error('Repo not found'), { status: 404 });
  const running = get(`SELECT id FROM jobs WHERE repo_id=? AND status IN ('queued','running')`, repoId);
  if (running) return running.id;
  const jid = id('job_');
  run('INSERT INTO jobs(id,repo_id,status,stage,created,updated,summary) VALUES(?,?,?,?,?,?,?)', jid, repoId, 'queued', 'queued', now(), now(), JSON.stringify({ mode, trigger }));
  audit(actor, 'harness.job_queued', jid, { repoId, mode, trigger });
  queue.push(jid); pump();
  return jid;
}
function pump() {
  const max = setting('policy', {}).maxParallelJobs || 2;
  while (active < max && queue.length) {
    const j = queue.shift(); active++;
    runJob(j).catch((e) => { run('UPDATE jobs SET status=?, updated=? WHERE id=?', 'failed', now(), j); log(j, 'GuardianAngel', 'Job failed: ' + e.message, 'error'); })
      .finally(() => { active--; pump(); });
  }
}

async function resetTree(dir) {
  await sh('git', ['checkout', '-f', '--', '.'], { cwd: dir });
  await sh('git', ['clean', '-fd', '-e', 'node_modules', '-e', '.venv', '-e', 'target', '-e', '.gradle', '-e', 'bin', '-e', 'obj'], { cwd: dir });
}

/**
 * forge = 'local' paths must resolve (after symlinks) inside one of GA_LOCAL_REPO_ROOTS (comma-separated, default
 * /repos) and never inside GuardianAngel's own data, keyring or work folders. Returns the real path or throws 400.
 */
export function localRepoPath(url) {
  const bad = (m) => Object.assign(new Error(m), { status: 400 });
  const roots = String(process.env.GA_LOCAL_REPO_ROOTS || '/repos').split(',').map((s) => s.trim()).filter(Boolean);
  let real; try { real = fs.realpathSync(String(url).replace(/^file:\/\//, '')); } catch { throw bad(`Local path not found: ${url}`); }
  const under = (p, root) => { let r; try { r = fs.realpathSync(root); } catch { return false; } return p === r || p.startsWith(r + path.sep); };
  const own = [DATA, WORK, process.env.GA_KEYRING_DIR || path.join(DATA, '..', 'keyring')];
  if (own.some((d) => under(real, d) || under(d, real))) throw bad('Local repositories cannot include GuardianAngel’s own data, keyring or work folders');
  if (!roots.some((r) => under(real, r))) throw bad(`Local repositories must be inside ${roots.join(' or ')} (set GA_LOCAL_REPO_ROOTS)`);
  if (!fs.statSync(real).isDirectory()) throw bad('Local repository path must be a folder');
  return real;
}

async function prepareLocal(repo, dir) {
  // forge = 'local': a folder on the GuardianAngel host (mounted read-only into the container).
  const src = localRepoPath(repo.url);
  fs.rmSync(dir, { recursive: true, force: true });
  if (fs.existsSync(path.join(src, '.git'))) { const r = await sh('git', ['clone', '--depth', '50', src, dir]); if (r.code) throw new Error(r.err); }
  else {
    fs.cpSync(src, dir, { recursive: true, filter: (p) => !/\/(node_modules|\.venv|target)(\/|$)/.test(p) });
    await sh('git', ['init', '-q', '-b', 'main'], { cwd: dir }); await sh('git', ['add', '-A'], { cwd: dir });
    await sh('git', ['-c', 'user.name=GuardianAngel', '-c', 'user.email=ga@local', 'commit', '-qm', 'baseline'], { cwd: dir });
  }
}

export async function runJob(jid) {
  const job = get('SELECT * FROM jobs WHERE id=?', jid);
  const repo = get('SELECT * FROM repos WHERE id=?', job.repo_id);
  const mode = JSON.parse(job.summary || '{}').mode || 'fix';
  run('UPDATE jobs SET status=?, updated=? WHERE id=?', 'running', now(), jid);
  const token = repo.token_sealed ? open(repo.token_sealed, 'repo:' + repo.id) : '';
  const dir = path.join(WORK, repo.id);
  const L = (a) => (m, lvl) => log(jid, a, m, lvl);
  const t0 = now();

  // 1 — Scout
  stage(jid, 'scout');
  if (repo.forge === 'local') await prepareLocal(repo, dir);
  else { const s = await syncWorktree(repo, token, dir); L('Scout')(s.cached ? 'Fetched latest changes into the cached workspace' : 'Cloned repository (shallow, partial)'); }
  const head = (await sh('git', ['rev-parse', '--short', 'HEAD'], { cwd: dir })).out.trim();
  const rc = recon(dir);
  const cmds = { installCmd: repo.install_cmd || rc.installCmd, testCmd: repo.test_cmd || rc.testCmd, buildCmd: rc.buildCmd };
  L('Scout')(`${rc.files} files · ${Object.entries(rc.languages).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${k} ${v}`).join(', ') || 'no source detected'} · ${rc.testFiles} test files`);
  if (rc.legacySignals.length) L('Scout')(`Legacy signals: ${rc.legacySignals.join('; ')}`, 'warn');
  L('Scout')(`Strategy: ${rc.strategy === 'legacy-safe' ? 'LEGACY-SAFE (minimal bumps only, every change verified, compensating controls preferred)' : 'standard'}`);
  const featBefore = featureInventory(dir);
  L('Scout')(`Feature inventory: ${featBefore.routes.length} routes, ${featBefore.exports.length} exports, ${featBefore.scripts.length} scripts`);
  setSummary(jid, { head, recon: rc, commands: cmds, features: { routes: featBefore.routes.length, exports: featBefore.exports.length } });

  // 2 — Verifier baseline
  let before = null;
  if (mode === 'fix' && (cmds.testCmd || cmds.buildCmd) && execMode() === 'off') L('Verifier')('Repository code is not executed: no isolated runner is configured (GA_RUNNER_URL). Fixes are verified by feature inventory only and flagged for human review.', 'warn');
  else if (mode === 'fix' && (cmds.testCmd || cmds.buildCmd)) {
    stage(jid, 'baseline');
    L('Verifier')(`Recording behaviour baseline: ${[cmds.installCmd, cmds.buildCmd, cmds.testCmd].filter(Boolean).join(' → ')}`);
    before = await runBehaviour(dir, cmds, L('Verifier'));
    L('Verifier')(`Baseline: ${before.passed} passing, ${before.failed} failing tests${Object.keys(before.tests).length ? '' : ` (test exit ${before.test ?? 'n/a'}, build exit ${before.build ?? 'n/a'})`}`);
  } else if (mode === 'fix') L('Verifier')('No test or build command found — fixes will be verified by feature inventory only and flagged for human review', 'warn');

  // 3 — Sentinel
  stage(jid, 'scan');
  const { findings } = await scanAll(dir, L('Sentinel'));
  const rows = findings.map((f) => ({ ...f, id: id('f_'), risk: riskScore(f) })).sort((a, b) => b.risk - a.risk);
  for (const f of rows) run('INSERT INTO findings(id,job_id,tool,rule,severity,title,file,line,package,ecosystem,installed,fixed,cve,risk,fingerprint) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    f.id, jid, f.tools.join('+'), f.rule, f.severity, f.title, f.file, f.line || 0, f.package || null, f.ecosystem || null, f.installed || null, f.fixed || null, f.cve || null, f.risk, f.fingerprint);
  const counts = rows.reduce((a, f) => ((a[f.severity] = (a[f.severity] || 0) + 1), a), {});
  L('Sentinel')(`${rows.length} unique findings — ${['critical', 'high', 'medium', 'low'].map((s) => `${counts[s] || 0} ${s}`).join(', ')}`);
  setSummary(jid, { counts, total: rows.length });

  // 4 — Triage
  stage(jid, 'triage');
  const top = rows.slice(0, 12).map((f) => `- [${f.severity}] ${f.title} (${f.package ? `${f.package}@${f.installed}` : `${f.file}:${f.line}`}${f.fixed ? `, fixed in ${f.fixed}` : ''})`).join('\n');
  const brief = rows.length ? await ask('Triage', `Write a 4-sentence plain-English risk brief for an engineering manager about these findings in ${repo.name}. Mention what to do first.\n${top}`).catch(() => null) : null;
  if (brief) { L('Triage')(brief); setSummary(jid, { brief }); } else L('Triage')(rows.length ? 'Ranked by deterministic risk score (severity × fix availability × exposure).' : 'Nothing to triage — clean scan.');
  if (mode === 'scan' || !rows.length || killed()) return finish(jid, repo, { status: rows.length ? 'scanned' : 'clean', t0, head });

  // 5 — Medic
  stage(jid, 'fix');
  const fixable = rows.filter((f) => f.risk >= (setting('policy', {}).minRiskToFix ?? 10));
  const { units, advisories } = await planFixes(dir, fixable, { allowAiPatches: !!(get(`SELECT model FROM agents WHERE name='Medic'`)?.model || setting('defaultAgentModel', '')) && rc.strategy !== 'legacy-safe-no-ai', log: L('Medic') });
  for (const a of advisories) run('UPDATE findings SET status=?, fix=? WHERE id=?', 'advisory', JSON.stringify({ reason: a.reason }), a.finding.id);
  L('Medic')(`${units.length} fix units planned (${units.filter((u) => u.kind !== 'patch').length} dependency, ${units.filter((u) => u.kind === 'patch').length} code) · ${advisories.length} advisories for humans`);
  if (!units.length) return finish(jid, repo, { status: 'advisories', t0, head, advisories });

  // 6 — Verifier: batch then bisect
  stage(jid, 'verify');
  let trials = 0;
  const trial = async (set) => {
    trials++; await resetTree(dir);
    for (const u of set) { const ok = await u.apply(dir); if (ok === false) return { ok: false, regressions: [`${u.title}: did not apply`] }; }
    if (!(await postApply(dir, set, L('Medic')))) return { ok: false, regressions: ['Lockfile could not be regenerated'] };
    const featAfter = featureInventory(dir);
    if (!before) return compare({ tests: {} }, { tests: {} }, featBefore, featAfter);
    const after = await runBehaviour(dir, cmds, L('Verifier'));
    return compare(before, after, featBefore, featAfter);
  };
  const rejected = [];
  const solve = async (set) => {
    if (killed()) return [];
    const r = await trial(set);
    if (r.ok) return set;
    if (set.length === 1) { rejected.push({ unit: set[0], why: r.regressions.slice(0, 5) }); L('Verifier')(`Dropped "${set[0].title}": ${r.regressions.slice(0, 3).join('; ')}`, 'warn'); return []; }
    const mid = Math.ceil(set.length / 2);
    const a = await solve(set.slice(0, mid)); const b = await solve(set.slice(mid));
    return [...a, ...b];
  };
  L('Verifier')(`Trying all ${units.length} fixes in one batch…`);
  let accepted = await solve(units);
  if (accepted.length && accepted.length !== units.length) {
    const r = await trial(accepted); // combined re-check
    if (!r.ok) { L('Verifier')('Accepted fixes conflict when combined — falling back to one-by-one', 'warn'); const keep = []; for (const u of accepted) { if ((await trial([...keep, u])).ok) keep.push(u); } accepted = keep; await trial(accepted); }
  }
  L('Verifier')(`${accepted.length}/${units.length} fixes verified with no regressions in ${trials} verification run${trials > 1 ? 's' : ''}${before ? '' : ' (feature inventory only — no tests)'}`);
  for (const u of accepted) for (const fid of u.ids) run('UPDATE findings SET status=?, fix=? WHERE id=?', 'fixed', JSON.stringify({ title: u.title, kind: u.kind }), fid);
  for (const r of rejected) for (const fid of r.unit.ids) run('UPDATE findings SET status=?, fix=? WHERE id=?', 'rejected', JSON.stringify({ title: r.unit.title, why: r.why }), fid);
  if (!accepted.length) { await resetTree(dir); return finish(jid, repo, { status: 'advisories', t0, head, advisories, rejected }); }

  // 7 — Herald
  stage(jid, 'pr');
  const diff = (await sh('git', ['diff'], { cwd: dir })).out;
  const stat = (await sh('git', ['diff', '--stat'], { cwd: dir })).out.trim().split('\n').pop();
  fs.mkdirSync(path.join(DATA, 'patches'), { recursive: true });
  fs.writeFileSync(path.join(DATA, 'patches', `${jid}.diff`), diff);
  const fixedRows = all(`SELECT * FROM findings WHERE job_id=? AND status='fixed'`, jid);
  const body = prBody(repo, fixedRows, advisories, rejected, before, accepted, trials, rc, stat);
  let pr = null;
  if (repo.forge !== 'local' && token && setting('policy', {}).openPRs !== false) {
    const branch = `guardianangel/fix-${new Date().toISOString().slice(0, 10)}-${jid.slice(-6)}`;
    const crit = fixedRows.filter((f) => f.severity === 'critical').length;
    await commitAndPush(repo, token, dir, branch, `fix(security): GuardianAngel remediation — ${fixedRows.length} findings\n\n${stat}`);
    pr = await openChangeRequest(repo, token, { branch, title: `GuardianAngel: fix ${fixedRows.length} vulnerabilit${fixedRows.length === 1 ? 'y' : 'ies'}${crit ? ` (${crit} critical)` : ''}`, body });
    L('Herald')(`Opened ${repo.forge === 'github' ? 'pull request' : 'merge request'} ${pr.url} — waiting for a human to review and merge`);
  } else { await resetTree(dir); L('Herald')('Patch saved (download from the job page). Connect a GitHub/GitLab token to open PRs/MRs automatically.'); }
  return finish(jid, repo, { status: pr ? 'awaiting-review' : 'patch-ready', t0, head, pr, advisories, rejected, accepted: accepted.length, trials, body });
}

function prBody(repo, fixed, advisories, rejected, before, accepted, trials, rc, stat) {
  const row = (f) => `| ${f.severity} | ${f.package ? `\`${f.package}\` ${f.installed}` : `\`${f.file}:${f.line}\``} | ${f.cve || f.rule} | ${JSON.parse(f.fix || '{}').title || ''} |`;
  return [`## 🛡️ GuardianAngel security remediation`, ``, `**${fixed.length} findings fixed** in ${accepted.length} change unit(s) · ${stat}`, ``,
    `| Severity | Where | Advisory | Change |`, `|---|---|---|---|`, ...fixed.slice(0, 60).map(row), ``,
    `### Proof nothing broke`, before ? `- Baseline before: **${before.passed} passing / ${before.failed} failing** tests${before.build != null ? `, build exit ${before.build}` : ''}.\n- After: every previously-passing test still passes; no route or export removed (${trials} verification run(s), batch-then-bisect).`
      : `- ⚠️ This repository has no runnable tests or build. Changes were checked against the feature inventory only (routes/exports unchanged). **Please review carefully.**`,
    rc.legacySignals.length ? `\n### Legacy notes\n${rc.legacySignals.map((s) => `- ${s}`).join('\n')}\nLegacy-safe policy applied: smallest version that fixes each advisory, no major upgrades.` : '',
    rejected?.length ? `\n### Fixes withheld because they broke behaviour\n${rejected.map((r) => `- ${r.unit.title}: ${r.why[0]}`).join('\n')}` : '',
    advisories.length ? `\n### Needs a human (${advisories.length})\n${advisories.slice(0, 25).map((a) => `- **${a.finding.severity}** ${a.finding.package || a.finding.file}: ${a.reason}`).join('\n')}` : '',
    `\n---\nGenerated by GuardianAngel. Review and merge are always human. Report signed with ML-DSA-65.`].join('\n');
}

function finish(jid, repo, r) {
  const rows = all('SELECT severity,status,title,package,installed,fixed,file,line,cve,risk,tool FROM findings WHERE job_id=?', jid);
  const report = { job: jid, repo: repo.name, head: r.head, finishedAt: new Date().toISOString(), durationSec: Math.round((now() - r.t0) / 1000), status: r.status, pr: r.pr || null, findings: rows,
    advisories: (r.advisories || []).length, rejected: (r.rejected || []).map((x) => ({ change: x.unit.title, why: x.why })), verification: { accepted: r.accepted || 0, runs: r.trials || 0 } };
  const json = JSON.stringify(report);
  run('UPDATE jobs SET status=?, stage=?, report=?, report_sig=?, updated=? WHERE id=?', r.status, 'done', json, sign(sha256(json)), now(), jid);
  setSummary(jid, { durationSec: report.durationSec, pr: r.pr || null, fixed: rows.filter((x) => x.status === 'fixed').length });
  audit('harness', 'harness.job_done', jid, { status: r.status, pr: r.pr?.url });
  log(jid, 'GuardianAngel', `Finished in ${report.durationSec}s — ${r.status}`);
  return report;
}
