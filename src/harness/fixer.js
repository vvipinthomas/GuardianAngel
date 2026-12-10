// Medic: builds "fix units" — small, independent, re-applicable changes. Dependency fixes are
// deterministic (no LLM, no cost): the LOWEST version that clears the advisory, staying in
// the same major line (majors become advisories, never automatic). Code fixes come from the
// Medic agent as a unified diff that must apply cleanly and stay inside one file.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import os from 'node:os';
import { sh } from './forge.js';
import { cmpVer } from './scanners.js';
import { ask } from '../agents/runtime.js';

const major = (v) => String(v).split('.')[0];
export function minimalFix(installed, fixedCsv) {
  const fixes = String(fixedCsv || '').split(/[, ]+/).filter((x) => /^\d/.test(x)).sort(cmpVer);
  if (!fixes.length) return null;
  const same = fixes.find((f) => major(f) === major(installed) && cmpVer(f, installed) > 0);
  if (same) return { version: same, major: false };
  const any = fixes.find((f) => cmpVer(f, installed) > 0);
  return any ? { version: any, major: true } : null;
}

/**
 * npm: never upgrade to a release the maintainers deprecated (e.g. lodash 4.18.0 "Bad release").
 * Returns the lowest non-deprecated, non-prerelease version ≥ v in the same major line, or v when
 * the registry cannot be reached (air-gapped installs) or nothing better exists.
 */
export async function npmSafeVersion(pkg, v, log = () => {}) {
  const registry = (process.env.GA_NPM_REGISTRY || 'https://registry.npmjs.org').replace(/\/$/, '');
  try {
    const r = await fetch(`${registry}/${pkg.startsWith('@') ? '@' + encodeURIComponent(pkg.slice(1)) : encodeURIComponent(pkg)}`, { headers: { accept: 'application/vnd.npm.install-v1+json' }, signal: AbortSignal.timeout(10000) });
    if (!r.ok) return v;
    const versions = (await r.json()).versions || {};
    if (!versions[v]?.deprecated) return v;
    const ok = Object.keys(versions).filter((x) => /^\d+\.\d+\.\d+$/.test(x) && major(x) === major(v) && cmpVer(x, v) >= 0 && !versions[x].deprecated).sort(cmpVer)[0];
    if (ok) { log(`${pkg} ${v} is deprecated on npm ("${String(versions[v].deprecated).slice(0, 80)}") — using ${ok} instead`); return ok; }
    log(`${pkg} ${v} is deprecated on npm and no newer ${major(v)}.x release exists — using it anyway; review manually`, 'warn');
    return v;
  } catch { return v; }
}

const rw = (root, file, fn) => { const p = path.join(root, file); const s = fs.readFileSync(p, 'utf8'); const n = fn(s); if (n === s) return false; fs.writeFileSync(p, n); return true; };
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function npmUnit(root, f, v) {
  const lockDir = path.dirname(f.file); const pj = path.join(lockDir, 'package.json');
  if (!fs.existsSync(path.join(root, pj))) return null;
  return { kind: 'npm', ecosystem: 'npm', dir: lockDir, title: `${f.package} ${f.installed} → ${v}`, apply(r) {
    return rw(r, pj, (s) => {
      const j = JSON.parse(s); let hit = false;
      for (const sec of ['dependencies', 'devDependencies', 'optionalDependencies']) if (j[sec]?.[f.package]) { const cur = j[sec][f.package]; const pre = /^[~^]/.exec(cur)?.[0] ?? ''; j[sec][f.package] = pre + v; hit = true; }
      if (!hit) { j.overrides = j.overrides || {}; j.overrides[f.package] = v; }
      return JSON.stringify(j, null, 2) + '\n';
    });
  } };
}
function pipUnit(root, f, v) {
  return { kind: 'pip', ecosystem: 'PyPI', title: `${f.package} ${f.installed} → ${v}`, apply: (r) => rw(r, f.file, (s) => s.replace(new RegExp(`^(\\s*${esc(f.package)}(?:\\[[^\\]]*\\])?\\s*==\\s*)${esc(f.installed)}`, 'mi'), `$1${v}`)) };
}
function mavenUnit(root, f, v) {
  const [g, a] = f.package.split(':');
  return { kind: 'maven', ecosystem: 'Maven', title: `${f.package} ${f.installed} → ${v}`, apply: (r) => rw(r, f.file, (s) => {
    if (f.file.endsWith('pom.xml')) {
      const depRe = new RegExp(`(<dependency>\\s*<groupId>${esc(g)}</groupId>\\s*<artifactId>${esc(a)}</artifactId>\\s*<version>)([^<]+)(</version>)`);
      const m = depRe.exec(s);
      if (m && !m[2].startsWith('${')) return s.replace(depRe, `$1${v}$3`);
      if (m && m[2].startsWith('${')) { const prop = m[2].slice(2, -1); return s.replace(new RegExp(`(<${esc(prop)}>)${esc(f.installed)}(</${esc(prop)}>)`), `$1${v}$2`); }
      const mgmt = `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version></dependency>`;
      if (/<dependencyManagement>\s*<dependencies>/.test(s)) return s.replace(/<dependencyManagement>\s*<dependencies>/, (x) => `${x}\n      <!-- GuardianAngel: pin transitive ${f.cve || ''} -->\n      ${mgmt}`);
      return s.replace(/<dependencies>/, `<dependencyManagement>\n    <dependencies>\n      <!-- GuardianAngel: pin transitive ${f.cve || ''} -->\n      ${mgmt}\n    </dependencies>\n  </dependencyManagement>\n  <dependencies>`);
    }
    return s.replace(new RegExp(`(['"]${esc(g)}:${esc(a)}:)${esc(f.installed)}(['"])`, 'g'), `$1${v}$2`);
  }) };
}
function nugetUnit(root, f, v) {
  return { kind: 'nuget', ecosystem: 'NuGet', title: `${f.package} ${f.installed} → ${v}`, apply: (r) => rw(r, f.file, (s) => s
    .replace(new RegExp(`(<package\\s+id="${esc(f.package)}"\\s+version=")${esc(f.installed)}"`, 'i'), `$1${v}"`)
    .replace(new RegExp(`(<PackageReference\\s+Include="${esc(f.package)}"\\s+Version=")${esc(f.installed)}"`, 'i'), `$1${v}"`)) };
}

/** Post-processing after a set of units is applied (lockfile regeneration). */
export async function postApply(root, units, log) {
  const dirs = [...new Set(units.filter((u) => u.kind === 'npm').map((u) => u.dir))];
  for (const d of dirs) {
    if (!fs.existsSync(path.join(root, d, 'package-lock.json'))) continue;
    const r = await sh('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: path.join(root, d), timeout: 600000 });
    if (r.code) { log(`npm lockfile regeneration failed in ${d || '.'}: ${r.err.slice(-300)}`, 'warn'); return false; }
  }
  return true;
}

function codeUnit(f, diff) {
  return { kind: 'patch', title: `${f.rule} in ${f.file}:${f.line}`, diff, async apply(r) {
    const tmp = path.join(os.tmpdir(), `ga-${crypto.randomUUID()}.diff`);
    fs.writeFileSync(tmp, diff);
    const res = await sh('git', ['apply', '--whitespace=nowarn', tmp], { cwd: r }); fs.rmSync(tmp, { force: true });
    return res.code === 0;
  } };
}

async function aiPatch(root, f, log) {
  const src = fs.readFileSync(path.join(root, f.file), 'utf8').split('\n');
  const from = Math.max(0, f.line - 40), to = Math.min(src.length, f.line + 40);
  const snippet = src.slice(from, to).map((l, i) => `${from + i + 1}: ${l}`).join('\n');
  const prompt = `Repository file: ${f.file}\nFinding: ${f.title} (rule ${f.rule}, ${f.cve || ''}) at line ${f.line}.\n\nCode (line numbers are for reference, not part of the file):\n${snippet}\n\nReturn ONLY a unified diff (---/+++ a/ b/ paths, @@ hunks with correct context) for ${f.file} that fixes this vulnerability with the smallest behaviour-preserving change. If no safe fix is possible, return NO_SAFE_FIX: <reason>.`;
  const out = await ask('Medic', prompt);
  if (!out) return null;
  if (/NO_SAFE_FIX/.test(out)) { log(`Medic: no safe automatic fix for ${f.file}:${f.line} — ${out.split('NO_SAFE_FIX')[1]?.slice(0, 160)}`, 'warn'); return null; }
  const diff = (/```(?:diff)?\n([\s\S]*?)```/.exec(out)?.[1] || out).trim() + '\n';
  const touched = [...diff.matchAll(/^\+\+\+ b\/(.+)$/gm)].map((m) => m[1].trim());
  const changed = diff.split('\n').filter((l) => /^[+-](?![+-])/.test(l)).length;
  if (touched.length !== 1 || touched[0] !== f.file || changed > 80) { log(`Medic patch for ${f.file} rejected: touches ${touched.join(',') || 'nothing'} (${changed} lines)`, 'warn'); return null; }
  const tmp = path.join(os.tmpdir(), `ga-chk-${crypto.randomUUID()}.diff`); fs.writeFileSync(tmp, diff);
  const chk = await sh('git', ['apply', '--check', '--whitespace=nowarn', tmp], { cwd: root }); fs.rmSync(tmp, { force: true });
  if (chk.code) { log(`Medic patch for ${f.file} does not apply cleanly`, 'warn'); return null; }
  return diff;
}

/** Plan fix units for findings. Returns { units, advisories }. */
export async function planFixes(root, findings, { allowAiPatches, log }) {
  const units = []; const advisories = [];
  const byPkg = new Map();
  for (const f of findings) {
    if (f.package) {
      const fx = minimalFix(f.installed, f.fixed);
      const key = `${f.ecosystem}|${f.package}|${f.installed}|${f.file}`;
      if (!fx) { advisories.push({ finding: f, reason: 'No fixed version exists for this release line (or the component is end-of-life) — apply a compensating control (disable the affected feature, WAF/virtual patch, network isolation) and monitor.' }); continue; }
      if (fx.major) { advisories.push({ finding: f, reason: `Only fixed in a new major version (${fx.version}). Major upgrades are never automatic: plan a migration.` }); continue; }
      const cur = byPkg.get(key);
      if (!cur || cmpVer(fx.version, cur.v) > 0) byPkg.set(key, { f, v: fx.version, ids: [...(cur?.ids || []), f.id] }); else cur.ids.push(f.id);
    } else if (/secret|gitleaks/i.test(f.tool) ) {
      advisories.push({ finding: f, reason: 'Rotate this credential now, then move it to a secret manager / environment variable. GuardianAngel does not rewrite secrets automatically because the replacement value must come from you.' });
    } else if (allowAiPatches && ['critical', 'high'].includes(f.severity) && f.file && f.line) {
      try { const d = await aiPatch(root, f, log); if (d) units.push({ ...codeUnit(f, d), ids: [f.id] }); else advisories.push({ finding: f, reason: 'Needs a human fix (no safe minimal patch).' }); }
      catch (e) { log('Medic error: ' + e.message, 'warn'); advisories.push({ finding: f, reason: 'Needs a human fix.' }); }
    } else advisories.push({ finding: f, reason: allowAiPatches ? 'Medium/low code finding — left for review.' : 'Code finding — set an agent model to enable AI patches, or fix manually.' });
  }
  for (const { f, v: wanted, ids } of byPkg.values()) {
    const v = String(f.ecosystem).toLowerCase() === 'npm' ? await npmSafeVersion(f.package, wanted, log) : wanted;
    const mk = { npm: npmUnit, PyPI: pipUnit, Maven: mavenUnit, NuGet: nugetUnit }[f.ecosystem] || ({ 'npm': npmUnit }[String(f.ecosystem).toLowerCase()]);
    const u = mk && mk(root, f, v);
    if (u) units.push({ ...u, ids }); else advisories.push({ finding: f, reason: `Upgrade ${f.package} to ${v} (automatic edits for ${f.ecosystem} manifests are not supported yet).` });
  }
  return { units, advisories };
}
