// Agent runtime: agents = model alias + system prompt + skills + allowed MCP tools + budget.
// Every model call goes through the same gateway (guardrails, budgets, audit) as external
// traffic. A global kill switch and per-run cancellation stop agents mid-loop.
import { all, get, run, id, now, audit, setting, setSetting } from '../db.js';
import { sha256, seal, open } from '../crypto.js';
import { complete, agentKey } from '../gateway/router.js';
import { visibleTools, callTool } from '../mcp/gateway.js';

const live = new Map(); // runId -> AbortController
const listeners = new Set();
export const onRunEvent = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };
const emit = (e) => { for (const l of listeners) try { l(e); } catch {} };

export const killed = () => setting('killswitch', false) === true;
export function setKill(actor, on) {
  setSetting('killswitch', !!on);
  if (on) for (const c of live.values()) c.abort();
  audit(actor, on ? 'agents.kill_switch_on' : 'agents.kill_switch_off');
}

export const CREW = [
  { name: 'Scout', role: 'recon', description: 'Maps the repo: languages, frameworks, runtimes, EOL components, test commands, legacy risk.', skills: ['legacy-characterization'], system: 'You are Scout, the reconnaissance agent of GuardianAngel. Summarise a repository inventory for engineers: stack, end-of-life components, how tests run, and the safest way to change it. Be concise and factual. Never invent files.' },
  { name: 'Sentinel', role: 'scan', description: 'Runs SAST, SCA, secrets and IaC scanners and normalises findings.', skills: [], system: 'You are Sentinel. You orchestrate security scanners and report only what tools found.' },
  { name: 'Triage', role: 'triage', description: 'Deduplicates, ranks by real risk (severity × exploitability × exposure) and explains each finding in plain English.', skills: ['risk-triage'], system: 'You are Triage. Rank findings by real-world risk. Mark likely false positives with a reason. Output JSON only when asked.' },
  { name: 'Medic', role: 'fix', description: 'Writes the smallest safe fix: minimal version bumps first, code patches second, compensating controls when no safe fix exists.', skills: ['secure-fix-minimal-change', 'dependency-upgrade-policy'], system: 'You are Medic. Produce the smallest change that removes the vulnerability without changing behaviour. Output a unified diff only, relative to the repository root. If no safe fix exists, say NO_SAFE_FIX and explain the compensating control.' },
  { name: 'Verifier', role: 'verify', description: 'Proves features still work: compares the feature baseline and test outcomes before vs after every fix; isolates any fix that breaks something.', skills: ['legacy-characterization'], system: 'You are Verifier. You only accept a change if every behaviour that worked before still works after.' },
  { name: 'Herald', role: 'pr', description: 'Opens the pull/merge request with evidence: what was fixed, proof nothing broke, and what needs a human.', skills: ['pr-writing'], system: 'You are Herald. Write clear, short PR descriptions for busy reviewers. Lead with risk removed and proof of no regressions.' },
];

export const SEED_SKILLS = [
  { name: 'secure-fix-minimal-change', description: 'Fix vulnerabilities with the smallest behaviour-preserving diff.', body: `# Secure fix — minimal change\n- Change as few lines as possible; never refactor while fixing.\n- Keep public signatures, routes, response shapes and config keys identical.\n- Prefer the library's own safe API (parameterised queries, safe YAML loaders, escaping helpers).\n- Never disable a test to make it pass. Never weaken auth or validation.\n- If the fix needs a behaviour change, stop and report NO_SAFE_FIX with the reason.` },
  { name: 'dependency-upgrade-policy', description: 'Choose the lowest version that clears the vulnerability.', body: `# Dependency upgrade policy\n1. Patch release in the same minor line if it fixes the CVE.\n2. Else minor release in the same major line.\n3. Major upgrades are never automatic: open an advisory with the migration notes.\n4. One package group per change so a failure can be isolated.\n5. Respect lockfiles; regenerate only the affected entries.` },
  { name: 'legacy-characterization', description: 'Protect behaviour of legacy apps that have few or no tests.', body: `# Legacy characterisation\n- Before changing anything, record what the app does today: routes/endpoints, exported symbols, CLI entry points, build output, and the pass/fail of every existing test.\n- A fix is accepted only if that baseline is unchanged (no route, export or passing test lost).\n- If there are no tests, the build must still succeed and the feature inventory must be identical; flag the change for human review.\n- Prefer compensating controls (config hardening, WAF/virtual patch, network isolation) over risky upgrades on end-of-life stacks.` },
  { name: 'risk-triage', description: 'Rank findings by real risk.', body: `# Risk triage\nrisk = severity weight × fix availability × exposure. Critical/High with a fixed version first. Secrets are always urgent (rotate, then remove). Test-only and dev-only dependencies rank lower. Duplicate findings across tools are merged.` },
  { name: 'pr-writing', description: 'PR/MR descriptions reviewers can approve in two minutes.', body: `# PR writing\nTitle: "GuardianAngel: fix N vulnerabilities (X critical)". Body: summary table, evidence of no regression (baseline before/after), anything needing a human, rollback note.` },
];

export function seedCrew() {
  for (const s of SEED_SKILLS) if (!get('SELECT 1 FROM skills WHERE name=?', s.name)) run('INSERT INTO skills(id,name,description,body,hash,created) VALUES(?,?,?,?,?,?)', id('sk_'), s.name, s.description, s.body, sha256(s.body), now());
  for (const a of CREW) if (!get('SELECT 1 FROM agents WHERE name=?', a.name)) run('INSERT INTO agents(id,name,role,description,model,system,skills,tools,max_steps,budget,builtin,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', id('ag_'), a.name, a.role, a.description, '', a.system, JSON.stringify(a.skills), '[]', 8, 5, 1, now());
}

export function systemPrompt(agent) {
  const sk = JSON.parse(agent.skills || '[]').map((n) => get('SELECT * FROM skills WHERE name=?', n)).filter(Boolean);
  return [agent.system, ...sk.map((s) => `\n\n## Skill: ${s.name}\n${s.body}`)].join('');
}

/** Single model call on behalf of an agent (used by the harness). Returns text or null when no model is configured. */
export async function ask(agentName, userText, { json = false } = {}) {
  const a = get('SELECT * FROM agents WHERE name=?', agentName);
  const model = a?.model || setting('defaultAgentModel', '');
  if (!a || !model || !a.enabled || killed()) return null;
  const r = await complete(agentKey(a), { model, temperature: 0, max_tokens: 3000, messages: [{ role: 'system', content: systemPrompt(a) }, { role: 'user', content: userText }], ...(json ? { response_format: { type: 'json_object' } } : {}) });
  return r.choices?.[0]?.message?.content || '';
}

/** Free-form tool-using agent run (Agents page → Run). */
export async function runAgent(actor, agentId, input) {
  const a = get('SELECT * FROM agents WHERE id=?', agentId);
  if (!a) throw Object.assign(new Error('Agent not found'), { status: 404 });
  if (killed()) throw Object.assign(new Error('Kill switch is ON — agents are stopped'), { status: 423 });
  const model = a.model || setting('defaultAgentModel', '');
  if (!model) throw Object.assign(new Error('Set a model for this agent (or a default agent model in Settings)'), { status: 400 });
  const rid = id('run_'); const ctl = new AbortController(); live.set(rid, ctl);
  run('INSERT INTO agent_runs(id,agent_id,status,input,started) VALUES(?,?,?,?,?)', rid, a.id, 'running', sealRun(rid, 'input', input), now());
  audit(actor, 'agent.run', a.name, { run: rid });
  const tools = visibleTools(JSON.parse(a.tools || '[]'));
  const msgs = [{ role: 'system', content: systemPrompt(a) }, { role: 'user', content: input }];
  const steps = []; let output = '', status = 'done';
  try {
    for (let i = 0; i < a.max_steps; i++) {
      if (ctl.signal.aborted || killed()) { status = 'stopped'; break; }
      const fresh = get('SELECT * FROM agents WHERE id=?', a.id);
      const r = await complete(agentKey(fresh), { model, messages: msgs, temperature: 0.2, ...(tools.length ? { tools: tools.map((t) => ({ type: 'function', function: { name: t.name, description: t.description, parameters: t.inputSchema } })) } : {}) }, { signal: ctl.signal });
      const m = r.choices[0].message; msgs.push(m);
      if (m.content) { output = m.content; steps.push({ t: now(), kind: 'say', text: m.content }); emit({ run: rid, kind: 'say', text: m.content }); }
      if (!m.tool_calls?.length) break;
      for (const tc of m.tool_calls) {
        let args = {}; try { args = JSON.parse(tc.function.arguments || '{}'); } catch {}
        steps.push({ t: now(), kind: 'tool', name: tc.function.name, args }); emit({ run: rid, kind: 'tool', name: tc.function.name });
        let result;
        try { const tr = await callTool(`agent:${a.name}`, JSON.parse(a.tools || '[]'), tc.function.name, args); result = (tr.content || []).map((c) => c.text || '').join('\n').slice(0, 20000); }
        catch (e) { result = 'ERROR: ' + e.message; }
        msgs.push({ role: 'tool', tool_call_id: tc.id, content: result });
        steps.push({ t: now(), kind: 'result', name: tc.function.name, text: result.slice(0, 2000) });
      }
      if (i === a.max_steps - 1) status = 'max-steps';
    }
  } catch (e) { status = 'error'; output = e.message; }
  live.delete(rid);
  const cost = get('SELECT spent FROM agents WHERE id=?', a.id).spent - a.spent;
  run('UPDATE agent_runs SET status=?, output=?, steps=?, cost=?, ended=? WHERE id=?', status, sealRun(rid, 'output', output), sealRun(rid, 'steps', JSON.stringify(steps)), cost, now(), rid);
  emit({ run: rid, kind: 'end', status });
  return { id: rid, status, output, steps, cost };
}
// Agent inputs, outputs and tool results can contain personal information: they are sealed at rest like every secret.
const sealed = (v) => typeof v === 'string' && v.startsWith('{"v":1,"alg":"ML-KEM');
const sealRun = (rid, field, v) => seal(String(v ?? ''), `run:${rid}:${field}`);
const openField = (rid, field, v) => { if (!sealed(v)) return v; try { return open(v, `run:${rid}:${field}`); } catch { return '[unreadable]'; } };
/** A run row as the console shows it (sealed fields opened; older plaintext rows pass through). */
export function openRun(r) {
  const steps = openField(r.id, 'steps', r.steps);
  let parsed = []; try { parsed = JSON.parse(steps || '[]'); } catch {}
  return { ...r, input: openField(r.id, 'input', r.input), output: openField(r.id, 'output', r.output), steps: parsed };
}
export function stopRun(actor, rid) { live.get(rid)?.abort(); audit(actor, 'agent.run_stop', rid); }
