// Sentinel: orchestrates real open-source scanners when present (Semgrep, Trivy, Gitleaks,
// OSV-Scanner — all bundled in the Docker image) and ALWAYS runs GuardianAngel's built-in
// engines (secret detection + dependency inventory → OSV.dev advisories) so a scan still
// works on a laptop with nothing installed. Findings are normalised and de-duplicated.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { sh, cleanEnv } from './forge.js';
const SG_ENV = () => cleanEnv({ SEMGREP_ENABLE_VERSION_CHECK: '0', SEMGREP_SEND_METRICS: 'off' });
import { SECRETS } from '../gateway/guardrails.js';
import { sha256 } from '../crypto.js';

const RULES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'rules', 'ga-rules.yml');
const SKIP = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__', '.gradle', 'bin', 'obj', '.idea', '.next', 'coverage', 'bower_components']);

export function* walk(root, rel = '') {
  let ents; try { ents = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    if (e.isSymbolicLink()) continue;
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) { if (!SKIP.has(e.name)) yield* walk(root, r); }
    else if (e.isFile()) yield r;
  }
}
const read = (root, r, max = 1_000_000) => { try { const st = fs.statSync(path.join(root, r)); if (st.size > max) return null; return fs.readFileSync(path.join(root, r), 'utf8'); } catch { return null; } };
const isBinary = (s) => s && s.slice(0, 2000).includes('\u0000');

let tools = null;
export async function detectTools() {
  if (tools) return tools;
  const has = async (c, a = ['--version']) => (await sh(c, a, { timeout: 30000, env: SG_ENV() })).code === 0;
  tools = { semgrep: await has('semgrep'), trivy: await has('trivy'), gitleaks: await has('gitleaks', ['version']), osv: await has('osv-scanner') };
  return tools;
}

const sevNorm = (s) => { s = String(s || '').toLowerCase(); return ['critical', 'high', 'medium', 'low'].find((x) => s.includes(x)) || (s === 'error' ? 'high' : s === 'warning' ? 'medium' : s === 'info' ? 'low' : 'medium'); };

// ---------- built-in: secrets ----------
export function builtinSecrets(root) {
  const out = [];
  for (const r of walk(root)) {
    if (/\.(png|jpe?g|gif|ico|pdf|zip|gz|jar|class|dll|exe|woff2?|ttf|mp4|lock)$/i.test(r) || /package-lock\.json$/.test(r)) continue;
    const s = read(root, r, 500_000); if (!s || isBinary(s)) continue;
    // Fixed, linear patterns applied line by line to repository files; no user-supplied regex (Semgrep regex_dos false positive).
    const lines = s.split('\n');
    lines.forEach((line, i) => {
      for (const d of SECRETS) { d.re.lastIndex = 0; if (d.re.test(line)) out.push({ tool: 'guardianangel-secrets', rule: d.type, severity: 'critical', title: `Hard-coded credential (${d.type})`, file: r, line: i + 1 }); } // nosemgrep: regex_dos — fixed linear patterns
      if (/(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*['"][^'"\s]{8,}['"]/i.test(line) && !/example|changeme|placeholder|\$\{|process\.env|os\.environ|getenv/i.test(line)) // nosemgrep: regex_dos — fixed linear pattern
        out.push({ tool: 'guardianangel-secrets', rule: 'GENERIC_SECRET', severity: 'high', title: 'Possible hard-coded secret', file: r, line: i + 1 });
    });
  }
  return out;
}

// ---------- built-in: dependency inventory ----------
export function inventory(root) {
  const deps = []; const add = (ecosystem, name, version, file, direct = true) => { if (name && version && /^\d/.test(version)) deps.push({ ecosystem, name, version: version.replace(/^[v=]/, ''), file, direct }); };
  for (const r of walk(root)) {
    const b = path.basename(r);
    if (b === 'package-lock.json') {
      try { const j = JSON.parse(read(root, r, 50e6)); const direct = new Set(Object.keys({ ...(j.packages?.['']?.dependencies || {}), ...(j.packages?.['']?.devDependencies || {}) }));
        if (j.packages) for (const [k, v] of Object.entries(j.packages)) { if (!k) continue; const n = k.split('node_modules/').pop(); add('npm', n, v.version, r, direct.has(n) && k === `node_modules/${n}`); }
        else for (const [n, v] of Object.entries(j.dependencies || {})) add('npm', n, v.version, r, true);
      } catch {}
    } else if (b === 'requirements.txt' || /^requirements.*\.txt$/.test(b)) {
      for (const l of (read(root, r) || '').split('\n')) { const m = /^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([0-9][^\s;#]*)/.exec(l); if (m) add('PyPI', m[1].replace(/\[.*\]/, ''), m[2], r); }
    } else if (b === 'Pipfile.lock' || b === 'poetry.lock') {
      const s = read(root, r, 20e6) || '';
      if (b === 'Pipfile.lock') { try { const j = JSON.parse(s); for (const sec of ['default', 'develop']) for (const [n, v] of Object.entries(j[sec] || {})) add('PyPI', n, String(v.version || '').replace('==', ''), r); } catch {} }
      else for (const m of s.matchAll(/\[\[package\]\]\s*name = "([^"]+)"\s*version = "([^"]+)"/g)) add('PyPI', m[1], m[2], r);
    } else if (b === 'pom.xml') {
      const s = read(root, r) || ''; const props = {};
      for (const m of s.matchAll(/<([A-Za-z0-9_.\-]+)>([^<${}]+)<\/\1>/g)) props[m[1]] = m[2].trim();
      for (const m of s.matchAll(/<dependency>\s*([\s\S]*?)<\/dependency>/g)) {
        const g = /<groupId>([^<]+)<\/groupId>/.exec(m[1])?.[1], a = /<artifactId>([^<]+)<\/artifactId>/.exec(m[1])?.[1]; let v = /<version>([^<]+)<\/version>/.exec(m[1])?.[1];
        if (v?.startsWith('${')) v = props[v.slice(2, -1)];
        if (g && a && v) add('Maven', `${g}:${a}`, v.trim(), r);
      }
    } else if (/^build\.gradle(\.kts)?$/.test(b)) {
      for (const m of (read(root, r) || '').matchAll(/['"]([\w.\-]+):([\w.\-]+):([0-9][\w.\-]*)['"]/g)) add('Maven', `${m[1]}:${m[2]}`, m[3], r);
    } else if (b === 'packages.config') {
      for (const m of (read(root, r) || '').matchAll(/<package\s+id="([^"]+)"\s+version="([^"]+)"/g)) add('NuGet', m[1], m[2], r);
    } else if (/\.(cs|vb|fs)proj$/.test(b)) {
      for (const m of (read(root, r) || '').matchAll(/<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"/g)) add('NuGet', m[1], m[2], r);
    } else if (b === 'composer.lock') {
      try { const j = JSON.parse(read(root, r, 20e6)); for (const p of [...(j.packages || []), ...(j['packages-dev'] || [])]) add('Packagist', p.name, p.version, r); } catch {}
    } else if (b === 'Gemfile.lock') {
      for (const m of (read(root, r) || '').matchAll(/^ {4}([a-zA-Z0-9_\-]+) \(([0-9][^)]*)\)$/gm)) add('RubyGems', m[1], m[2], r);
    } else if (b === 'go.mod') {
      for (const m of (read(root, r) || '').matchAll(/^\s*([\w.\-]+\.[\w.\-\/]+)\s+v([0-9][^\s]*)/gm)) add('Go', m[1], m[2], r);
    } else if (b === 'Cargo.lock') {
      for (const m of (read(root, r, 20e6) || '').matchAll(/name = "([^"]+)"\nversion = "([^"]+)"/g)) add('crates.io', m[1], m[2], r);
    }
  }
  const seen = new Set();
  return deps.filter((d) => { const k = `${d.ecosystem}|${d.name}|${d.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

// ---------- OSV.dev advisories ----------
const vulnCache = new Map();
// Air-gapped installs can point at an internal OSV mirror.
const OSV = () => (process.env.GA_OSV_URL || 'https://api.osv.dev').replace(/\/$/, '');
const cmpVer = (a, b) => { const pa = String(a).split(/[.+-]/).map((x) => (isNaN(x) ? x : +x)), pb = String(b).split(/[.+-]/).map((x) => (isNaN(x) ? x : +x)); for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] ?? 0, y = pb[i] ?? 0; if (x === y) continue; if (typeof x === 'number' && typeof y === 'number') return x - y; return String(x) < String(y) ? -1 : 1; } return 0; };
export { cmpVer };

function osvSeverity(v) {
  const db = v.database_specific?.severity; if (db) return sevNorm(db);
  const cvss = v.severity?.find((s) => s.type?.startsWith('CVSS'))?.score || '';
  const m = /CVSS:3\.\d\/(.*)/.exec(cvss);
  if (m) { const p = Object.fromEntries(m[1].split('/').map((x) => x.split(':'))); if (p.AV === 'N' && p.PR === 'N' && (p.C === 'H' || p.I === 'H')) return 'critical'; if (p.C === 'H' || p.I === 'H' || p.A === 'H') return 'high'; return 'medium'; }
  return 'medium';
}
/** Fixed versions that apply to the installed version. */
function fixedFor(v, dep) {
  const fixes = [];
  for (const a of v.affected || []) {
    if (a.package?.name?.toLowerCase() !== dep.name.toLowerCase()) continue;
    for (const r of a.ranges || []) { if (r.type === 'GIT') continue; let introduced = '0';
      for (const e of r.events || []) { if (e.introduced) introduced = e.introduced; if (e.fixed && (introduced === '0' || cmpVer(dep.version, introduced) >= 0) && cmpVer(dep.version, e.fixed) < 0) fixes.push(e.fixed); } }
  }
  return fixes.sort(cmpVer);
}

export async function osvLookup(deps, log = () => {}) {
  const out = [];
  for (let i = 0; i < deps.length; i += 500) {
    const batch = deps.slice(i, i + 500);
    let res;
    try { res = await fetch(`${OSV()}/v1/querybatch`, { method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(60000), body: JSON.stringify({ queries: batch.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }) }); }
    catch (e) { log(`OSV.dev unreachable (${e.message}); dependency advisories skipped`, 'warn'); return out; }
    if (!res.ok) { log(`OSV.dev returned ${res.status}`, 'warn'); return out; }
    const j = await res.json();
    for (let k = 0; k < batch.length; k++) for (const v of j.results?.[k]?.vulns || []) {
      let full = vulnCache.get(v.id);
      if (!full) { try { full = await (await fetch(`${OSV()}/v1/vulns/${encodeURIComponent(v.id)}`, { signal: AbortSignal.timeout(20000) })).json(); vulnCache.set(v.id, full); } catch { continue; } }
      const d = batch[k]; const fixes = fixedFor(full, d);
      out.push({ tool: 'osv.dev', rule: full.id, cve: (full.aliases || []).find((a) => a.startsWith('CVE-')) || full.id, severity: osvSeverity(full), title: full.summary || full.details?.slice(0, 120) || full.id,
        file: d.file, line: 0, package: d.name, ecosystem: d.ecosystem, installed: d.version, fixed: fixes.join(','), direct: d.direct });
    }
  }
  return out;
}

// ---------- external scanners ----------
async function semgrep(root, log) {
  const configs = [process.env.GA_SEMGREP_CONFIG || 'p/default', RULES];
  for (const cfg of configs) {
    const r = await sh('semgrep', ['scan', '--config', cfg, '--json', '--metrics=off', '--quiet', '--timeout', '30', '--max-target-bytes', '1000000', '.'], { cwd: root, timeout: 900000, env: SG_ENV() });
    try { const j = JSON.parse(r.out); log(`Semgrep (${cfg === RULES ? 'GuardianAngel offline rules' : cfg}): ${j.results.length} results`);
      return j.results.map((x) => ({ tool: 'semgrep', rule: x.check_id.split('.').pop(), severity: sevNorm(x.extra.metadata?.impact || x.extra.severity), title: x.extra.message.split('\n')[0].slice(0, 200), file: x.path, line: x.start.line, cve: (x.extra.metadata?.cwe || [])[0] || '' })); }
    catch { log(`Semgrep config ${cfg} unavailable, trying next`, 'warn'); }
  }
  return [];
}
async function trivy(root, log) {
  const r = await sh('trivy', ['fs', '--scanners', 'vuln,misconfig', '--format', 'json', '--quiet', '--skip-dirs', 'node_modules', '.'], { cwd: root, timeout: 900000 });
  try { const j = JSON.parse(r.out); const out = [];
    for (const res of j.Results || []) {
      for (const v of res.Vulnerabilities || []) out.push({ tool: 'trivy', rule: v.VulnerabilityID, cve: v.VulnerabilityID, severity: sevNorm(v.Severity), title: v.Title || v.VulnerabilityID, file: res.Target, line: 0, package: v.PkgName, ecosystem: res.Type, installed: v.InstalledVersion, fixed: v.FixedVersion || '' });
      for (const m of res.Misconfigurations || []) if (m.Status === 'FAIL') out.push({ tool: 'trivy', rule: m.ID, severity: sevNorm(m.Severity), title: m.Title, file: res.Target, line: m.CauseMetadata?.StartLine || 0 });
    }
    log(`Trivy: ${out.length} results`); return out;
  } catch { log('Trivy produced no JSON: ' + r.err.slice(0, 200), 'warn'); return []; }
}
async function gitleaks(root, log) {
  const rep = path.join(os.tmpdir(), `gl-${Date.now()}.json`);
  await sh('gitleaks', ['detect', '--no-git', '--source', '.', '--report-format', 'json', '--report-path', rep, '--redact'], { cwd: root, timeout: 600000 });
  try { const j = JSON.parse(fs.readFileSync(rep, 'utf8')); fs.rmSync(rep, { force: true }); log(`Gitleaks: ${j.length} results`);
    return j.map((x) => ({ tool: 'gitleaks', rule: x.RuleID, severity: 'critical', title: `Secret: ${x.Description}`, file: x.File, line: x.StartLine }));
  } catch { return []; }
}
async function osvScanner(root, log) {
  let r = await sh('osv-scanner', ['scan', 'source', '-r', '--format', 'json', '.'], { cwd: root, timeout: 900000 });
  if (!r.out.trim().startsWith('{')) r = await sh('osv-scanner', ['--format', 'json', '-r', '.'], { cwd: root, timeout: 900000 });
  try { const j = JSON.parse(r.out); const out = [];
    for (const res of j.results || []) for (const p of res.packages || []) for (const v of p.vulnerabilities || [])
      out.push({ tool: 'osv-scanner', rule: v.id, cve: (v.aliases || []).find((a) => a.startsWith('CVE-')) || v.id, severity: osvSeverity(v), title: v.summary || v.id, file: path.relative(root, res.source?.path || '') || res.source?.path, line: 0, package: p.package.name, ecosystem: p.package.ecosystem, installed: p.package.version, fixed: fixedFor(v, { name: p.package.name, version: p.package.version }).join(',') });
    log(`OSV-Scanner: ${out.length} results`); return out;
  } catch { return []; }
}

export async function scanAll(root, log = () => {}) {
  const t = await detectTools();
  log(`Scanners available: ${Object.entries(t).filter(([, v]) => v).map(([k]) => k).join(', ') || 'none (built-in engines only)'}`);
  const jobs = [Promise.resolve(builtinSecrets(root))];
  const deps = inventory(root);
  log(`Dependency inventory: ${deps.length} packages across ${new Set(deps.map((d) => d.ecosystem)).size} ecosystems`);
  jobs.push(t.osv ? osvScanner(root, log).then((x) => (x.length ? x : osvLookup(deps, log))) : osvLookup(deps, log));
  if (t.semgrep) jobs.push(semgrep(root, log));
  if (t.trivy) jobs.push(trivy(root, log));
  if (t.gitleaks) jobs.push(gitleaks(root, log));
  const all = (await Promise.all(jobs)).flat();
  // de-duplicate across tools: same package+advisory or same file+line+rule family
  const map = new Map();
  for (const f of all) {
    const fp = f.package ? sha256(`dep|${f.ecosystem}|${f.package}|${f.installed}|${f.cve || f.rule}`) : sha256(`code|${f.file}|${f.line}|${(f.rule || '').toLowerCase().replace(/[^a-z]/g, '').slice(0, 12)}`);
    const ex = map.get(fp);
    if (!ex) map.set(fp, { ...f, fingerprint: fp, tools: [f.tool] });
    else { ex.tools.push(f.tool); if (!ex.fixed && f.fixed) ex.fixed = f.fixed; }
  }
  return { findings: [...map.values()], deps };
}

const W = { critical: 100, high: 40, medium: 10, low: 2 };
/** Deterministic risk score 0–100: severity × fix availability × exposure. */
export function riskScore(f) {
  let s = W[f.severity] || 5;
  if (f.tool?.includes('secret') || f.tool === 'gitleaks') s = 100;
  if (f.fixed) s *= 1.0; else if (f.package) s *= 0.8;
  if (f.direct === false) s *= 0.85;
  if (/test|spec|__tests__|fixtures|examples?\//i.test(f.file || '')) s *= 0.4;
  if ((f.tools || []).length > 1) s *= 1.1;
  return Math.min(100, Math.round(s));
}
