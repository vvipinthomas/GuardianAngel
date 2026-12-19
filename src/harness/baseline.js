// Scout + Verifier: reverse-engineering analysis (REA) of what the app does today, so every
// fix can be proven not to break it. Works on legacy apps with few or no tests:
//   1. Feature inventory — HTTP routes, exported API, CLI/package scripts (static analysis).
//   2. Behaviour baseline — the pass/fail of every individual test (JUnit XML, TAP, pytest,
//      Jest/Vitest/Mocha summaries) plus build success.
// A change is accepted only if no route/export disappears and no previously-passing test fails.
import fs from 'node:fs';
import path from 'node:path';
import { sh, cleanEnv } from './forge.js';
import { walk } from './scanners.js';

const read = (root, r) => { try { const p = path.join(root, r); if (fs.statSync(p).size > 800_000) return ''; return fs.readFileSync(p, 'utf8'); } catch { return ''; } };
const exists = (root, r) => fs.existsSync(path.join(root, r));

// Lifecycle data as of 2026-12 (verify against endoflife.date for your policy).
const EOL = [
  { test: (s) => s.node && +s.node < 22, label: (s) => `Node.js ${s.node} (end-of-life; 22 or 24 LTS recommended)` },
  { test: (s) => s.python && /^2\./.test(s.python), label: () => 'Python 2 (EOL 2020-01-01)' },
  { test: (s) => s.python && /^3\.(?:[0-9])$/.test(s.python), label: (s) => `Python ${s.python} (EOL)` },
  { test: (s) => s.java && /^(1\.)?[5-7]$/.test(s.java), label: (s) => `Java ${s.java} (no public updates)` },
  { test: (s) => s.java && /^(1\.)?8$/.test(s.java), label: () => 'Java 8 (legacy; vendor support only)' },
  { test: (s) => s.dotnet && /^(netcoreapp|net5|net6|net7|net8)/.test(s.dotnet), label: (s) => `${s.dotnet} (out of Microsoft support)` },
  { test: (s) => s.dotnet && /^v?[1-3]\.|^v4\.[0-5]/.test(s.dotnet), label: (s) => `.NET Framework ${s.dotnet} (out of support)` },
];
const LEGACY_LIBS = [
  [/"angular":\s*"[~^]?1\./, 'AngularJS 1.x (EOL 2021-12)'], [/"jquery":\s*"[~^]?(1\.|2\.|3\.[0-4]\.)/, 'jQuery < 3.5 (XSS advisories)'],
  [/log4j<\/artifactId>\s*<version>1\./, 'Log4j 1.x (EOL 2015)'], [/struts-core<\/artifactId>\s*<version>1\./, 'Struts 1 (EOL)'],
  [/spring-boot-starter-parent<\/artifactId>\s*<version>[12]\./, 'Spring Boot 1.x/2.x (OSS support ended)'], [/"moment":/, 'moment.js (in maintenance mode)'],
  [/"request":\s*"/, 'request (deprecated npm package)'], [/Django==(1\.|2\.|3\.)/, 'Django < 4 (EOL)'],
];

export function recon(root) {
  const files = [...walk(root)];
  const langs = {}; const ext = { js: 'JavaScript', mjs: 'JavaScript', ts: 'TypeScript', py: 'Python', java: 'Java', kt: 'Kotlin', cs: 'C#', vb: 'VB.NET', go: 'Go', rb: 'Ruby', php: 'PHP', rs: 'Rust', scala: 'Scala', cbl: 'COBOL', cob: 'COBOL', pl: 'Perl', jsp: 'JSP', aspx: 'ASP.NET WebForms' };
  for (const f of files) { const e = f.split('.').pop().toLowerCase(); if (ext[e]) langs[ext[e]] = (langs[ext[e]] || 0) + 1; }
  const stack = {}; const signals = [];
  const pkg = exists(root, 'package.json') ? JSON.parse(read(root, 'package.json') || '{}') : null;
  if (pkg) { stack.node = (/(\d+)/.exec(read(root, '.nvmrc') || pkg.engines?.node || '') || [])[1]; }
  const pyv = /(\d\.\d+)/.exec(read(root, 'runtime.txt') || read(root, '.python-version') || (/python_requires\s*=\s*['"][>=~]*([\d.]+)/.exec(read(root, 'setup.py'))?.[1] || ''));
  if (pyv) stack.python = pyv[1];
  if (files.some((f) => f.endsWith('.py')) && files.filter((f) => f.endsWith('.py')).slice(0, 40).some((f) => /^\s*print\s+["'][^)]*$/m.test(read(root, f)))) { stack.python = '2.7'; signals.push('Python 2 print statements found'); }
  const pom = read(root, 'pom.xml');
  if (pom) stack.java = /<maven\.compiler\.(?:source|release)>([\d.]+)</.exec(pom)?.[1] || /<java\.version>([\d.]+)</.exec(pom)?.[1];
  const gradle = read(root, 'build.gradle') || read(root, 'build.gradle.kts');
  if (gradle && !stack.java) stack.java = /sourceCompatibility\s*=\s*['"]?(?:JavaVersion\.VERSION_)?([\d._]+)/.exec(gradle)?.[1]?.replace('_', '.');
  const proj = files.find((f) => /\.(cs|vb)proj$/.test(f));
  if (proj) { const s = read(root, proj); stack.dotnet = /<TargetFramework>([^<]+)</.exec(s)?.[1] || /<TargetFrameworkVersion>([^<]+)</.exec(s)?.[1]; }
  if (files.some((f) => f.endsWith('packages.config'))) signals.push('NuGet packages.config (legacy .NET project format)');
  const blob = [JSON.stringify(pkg || {}), pom, gradle, read(root, 'requirements.txt')].join('\n');
  for (const [re, label] of LEGACY_LIBS) if (re.test(blob)) signals.push(label);
  for (const e of EOL) if (e.test(stack)) signals.push(e.label(stack));
  if (langs.COBOL) signals.push('COBOL sources (mainframe)'); if (langs['ASP.NET WebForms']) signals.push('ASP.NET WebForms'); if (langs.JSP) signals.push('JSP views');
  const testFiles = files.filter((f) => /(^|\/)(tests?|__tests__|spec)\/|[._-](test|spec)\.[a-z]+$|Test\.java$|Tests?\.cs$|_test\.go$/i.test(f)).length;
  const cmds = detectCommands(root, pkg, files);
  const legacyScore = Math.min(100, signals.length * 18 + (testFiles === 0 ? 25 : testFiles < 5 ? 10 : 0));
  return { languages: langs, stack, legacySignals: signals, legacyScore, testFiles, files: files.length, ...cmds,
    strategy: legacyScore >= 50 ? 'legacy-safe' : 'standard' };
}

function detectCommands(root, pkg, files) {
  let install = null, test = null, build = null;
  if (pkg) {
    install = exists(root, 'package-lock.json') ? 'npm ci --ignore-scripts --no-audit --no-fund' : exists(root, 'yarn.lock') ? 'yarn install --frozen-lockfile --ignore-scripts' : exists(root, 'pnpm-lock.yaml') ? 'pnpm install --frozen-lockfile --ignore-scripts' : 'npm install --ignore-scripts --no-audit --no-fund';
    if (pkg.scripts?.test && !/no test specified/.test(pkg.scripts.test)) test = 'npm test';
    if (pkg.scripts?.build) build = 'npm run build';
  } else if (exists(root, 'pom.xml')) { test = 'mvn -B -q test'; build = 'mvn -B -q -DskipTests package'; }
  else if (exists(root, 'build.gradle') || exists(root, 'build.gradle.kts')) { const g = exists(root, 'gradlew') ? './gradlew' : 'gradle'; test = `${g} test --console=plain`; build = `${g} assemble --console=plain`; }
  else if (files.some((f) => /\.(sln|csproj)$/.test(f))) { test = 'dotnet test'; build = 'dotnet build'; }
  else if (exists(root, 'go.mod')) { test = 'go test ./... -v'; build = 'go build ./...'; }
  else if (files.some((f) => f.endsWith('.py'))) {
    install = exists(root, 'requirements.txt') ? 'python3 -m pip install -q -r requirements.txt' : null;
    if (files.some((f) => /test_.*\.py$|_test\.py$/.test(f))) test = 'python3 -m pytest -q -rA --junitxml=.ga-junit.xml';
  } else if (exists(root, 'Gemfile')) { install = 'bundle install'; test = 'bundle exec rake test'; }
  return { installCmd: install, testCmd: test, buildCmd: build };
}

// ---------- feature inventory (static REA) ----------
const ROUTE_RES = [
  /\b(?:app|router|server|api)\.(get|post|put|patch|delete|all|use)\(\s*['"`]([^'"`]+)['"`]/g, // Express/Koa/Fastify
  /@(?:app|bp|router|api|blueprint)\.(route|get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/g, // Flask/FastAPI
  /@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*"([^"]*)"/g, // Spring
  /\[(?:Http(Get|Post|Put|Patch|Delete)|(Route))\(\s*"([^"]*)"/g, // ASP.NET
  /\bpath\(\s*r?['"]([^'"]*)['"]\s*,/g, // Django
  /Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]/g, // Laravel
  /^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]/gm, // Rails routes / Sinatra
];
export function featureInventory(root) {
  const routes = new Set(), exports = new Set();
  for (const f of walk(root)) {
    if (!/\.(js|mjs|cjs|ts|py|java|kt|cs|php|rb)$/.test(f) || /(^|\/)(tests?|__tests__|spec)\/|\.(test|spec)\./.test(f)) continue;
    const s = read(root, f); if (!s) continue;
    for (const re of ROUTE_RES) { re.lastIndex = 0; for (const m of s.matchAll(re)) { const parts = m.slice(1).filter(Boolean); const p = parts[parts.length - 1]; const verb = parts.length > 1 ? parts[0].toUpperCase() : 'ANY'; routes.add(`${verb} ${p}`); } }
    if (/\.(js|mjs|ts)$/.test(f)) {
      for (const m of s.matchAll(/^export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let)\s+([A-Za-z0-9_$]+)/gm)) exports.add(`${f}#${m[1]}`);
      for (const m of s.matchAll(/(?:module\.)?exports\.([A-Za-z0-9_$]+)\s*=/g)) exports.add(`${f}#${m[1]}`);
    }
  }
  let scripts = [];
  try { scripts = Object.keys(JSON.parse(read(root, 'package.json')).scripts || {}); } catch {}
  return { routes: [...routes].sort(), exports: [...exports].sort(), scripts };
}

// ---------- behaviour baseline (tests + build) ----------
function parseTests(out, root) {
  const tests = {};
  // JUnit XML (Maven surefire, Gradle, pytest --junitxml, dotnet with logger, Jest-junit…)
  for (const f of walk(root)) {
    if (!/(TEST-.*\.xml|junit.*\.xml|\.ga-junit\.xml|test-results\/.*\.xml)$/i.test(f)) continue;
    const s = read(root, f);
    for (const m of s.matchAll(/<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g)) {
      const name = /name="([^"]*)"/.exec(m[1])?.[1]; const cls = /classname="([^"]*)"/.exec(m[1])?.[1] || '';
      if (!name) continue; const body = m[3] || '';
      tests[`${cls}::${name}`] = /<(failure|error)\b/.test(body) ? 'fail' : /<skipped/.test(body) ? 'skip' : 'pass';
    }
  }
  // TAP (node --test, tap, prove)
  for (const m of out.matchAll(/^\s*(not ok|ok)\s+\d+\s+-?\s*(.+?)(?:\s+#\s*(SKIP|TODO).*)?$/gm)) tests[`tap::${m[2].trim()}`] = m[3] ? 'skip' : m[1] === 'ok' ? 'pass' : 'fail';
  // pytest -rA short summary
  for (const m of out.matchAll(/^(PASSED|FAILED|ERROR)\s+(\S+)/gm)) tests[`py::${m[2]}`] = m[1] === 'PASSED' ? 'pass' : 'fail';
  // go test -v
  for (const m of out.matchAll(/^--- (PASS|FAIL|SKIP): (\S+)/gm)) tests[`go::${m[2]}`] = m[1].toLowerCase();
  // Jest/Vitest verbose ✓ / ✕
  for (const m of out.matchAll(/^\s*(✓|√|✔|✕|×|✖)\s+(.+?)(?:\s+\(\d+\s*ms\))?$/gm)) tests[`js::${m[2].trim()}`] = /[✓√✔]/.test(m[1]) ? 'pass' : 'fail';
  return tests;
}

/**
 * Where untrusted repository code (install/build/test) may run:
 *  'runner' — the isolated runner container (GA_RUNNER_URL + GA_RUNNER_TOKEN); the safe production setting.
 *  'local'  — inside the server process's container (GA_ALLOW_LOCAL_EXEC=1). That code could read the keyring,
 *             database and server environment: only for single-tenant trials with repositories you fully trust.
 *  'off'    — never run repository code; fixes are verified by feature inventory only and flagged for review.
 */
export function execMode() {
  if (process.env.GA_RUNNER_URL) return 'runner';
  return process.env.GA_ALLOW_LOCAL_EXEC === '1' ? 'local' : 'off';
}
let WORK_ROOT = null;
/** The folder shared with the runner (repository worktrees live under it). */
export function setWorkRoot(dir) { WORK_ROOT = path.resolve(dir); }

async function viaRunner(root, cmd, timeout) {
  const rel = path.relative(WORK_ROOT || path.dirname(root), root).split(path.sep).join('/');
  try {
    const res = await fetch(new URL('/run', process.env.GA_RUNNER_URL), {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.GA_RUNNER_TOKEN || ''}` },
      body: JSON.stringify({ dir: rel, cmd, timeout }), signal: AbortSignal.timeout(timeout + 60000),
    });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) return { code: 126, out: '', err: `runner refused (${res.status}): ${j.error || ''}` };
    return { code: j.code, out: j.out || '', err: j.err || '' };
  } catch (e) { return { code: 126, out: '', err: 'runner unreachable: ' + e.message }; }
}

export async function runBehaviour(root, { installCmd, testCmd, buildCmd }, log = () => {}) {
  const env = cleanEnv({ NODE_ENV: 'test', PYTHONDONTWRITEBYTECODE: '1' });
  const mode = execMode();
  if (mode === 'off') throw new Error('Repository code execution is disabled (no isolated runner configured)');
  const run = (cmd, timeout) => (mode === 'runner' ? viaRunner(root, cmd, timeout) : sh('sh', ['-c', cmd], { cwd: root, env, timeout }));
  for (const f of walk(root)) if (/(TEST-.*\.xml|\.ga-junit\.xml)$/.test(f)) fs.rmSync(path.join(root, f), { force: true });
  const res = { install: null, build: null, test: null, tests: {}, passed: 0, failed: 0 };
  if (installCmd) { const r = await run(installCmd, 1200000); res.install = r.code; if (r.code) log(`Install exited ${r.code}: ${r.err.slice(-300)}`, 'warn'); }
  if (buildCmd) { const r = await run(buildCmd, 1200000); res.build = r.code; }
  if (testCmd) {
    const r = await run(testCmd, 1800000); res.test = r.code;
    res.tests = parseTests(r.out + '\n' + r.err, root);
    res.tail = (r.out + r.err).slice(-1500);
  }
  res.passed = Object.values(res.tests).filter((x) => x === 'pass').length;
  res.failed = Object.values(res.tests).filter((x) => x === 'fail').length;
  return res;
}

/** Compare before/after. Returns { ok, regressions[] }. */
export function compare(before, after, featBefore, featAfter) {
  const reg = [];
  for (const [t, s] of Object.entries(before.tests)) if (s === 'pass' && after.tests[t] !== 'pass') reg.push(`Test no longer passes: ${t}${after.tests[t] ? '' : ' (missing)'}`);
  if (!Object.keys(before.tests).length && before.test === 0 && after.test !== 0) reg.push(`Test command now exits ${after.test} (was 0)`);
  if (before.build === 0 && after.build !== 0) reg.push(`Build now fails (exit ${after.build})`);
  if (before.install === 0 && after.install !== 0) reg.push(`Dependency install now fails (exit ${after.install})`);
  if (featBefore && featAfter) {
    for (const r of featBefore.routes) if (!featAfter.routes.includes(r)) reg.push(`Route removed: ${r}`);
    for (const e of featBefore.exports) if (!featAfter.exports.includes(e)) reg.push(`Export removed: ${e}`);
  }
  return { ok: reg.length === 0, regressions: reg };
}
