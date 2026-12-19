// GitHub + GitLab (cloud or self-hosted) integration: list/import repos in bulk, fast
// cached shallow clones, branch/commit/push, open PR/MR, install webhooks, verify webhook
// signatures. Tokens are passed to git through GIT_CONFIG_* env vars, never argv or URLs,
// so they never appear in process listings, remotes or logs.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const SAFE_ENV = ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy', 'SSL_CERT_FILE', 'NODE_EXTRA_CA_CERTS', 'REQUESTS_CA_BUNDLE', 'GIT_SSL_CAINFO', 'JAVA_HOME', 'GOPATH', 'DOTNET_ROOT'];
export function cleanEnv(extra = {}) {
  const e = {}; for (const k of SAFE_ENV) if (process.env[k]) e[k] = process.env[k];
  return { ...e, CI: 'true', GIT_TERMINAL_PROMPT: '0', ...extra };
}

// On Windows npm/npx are .cmd shims that spawn() cannot run without a shell: call Node's bundled CLI instead.
function resolveCmd(cmd, args) {
  if (process.platform !== 'win32' || (cmd !== 'npm' && cmd !== 'npx')) return [cmd, args];
  const cli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', `${cmd}-cli.js`);
  return fs.existsSync(cli) ? [process.execPath, [cli, ...args]] : [cmd, args];
}

/** Run a command with an argv array (no shell). Resolves {code, out, err}. */
export function sh(cmd, args, { cwd, env, timeout = 600000, input } = {}) {
  [cmd, args] = resolveCmd(cmd, args);
  return new Promise((resolve) => {
    const p = spawn(cmd, args, { cwd, env: env || cleanEnv(), stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = ''; const cap = 8e6;
    p.stdout.on('data', (d) => { if (out.length < cap) out += d; });
    p.stderr.on('data', (d) => { if (err.length < cap) err += d; });
    const t = setTimeout(() => { p.kill('SIGKILL'); err += '\n[timeout]'; }, timeout);
    p.on('error', (e) => { clearTimeout(t); resolve({ code: 127, out, err: String(e.message) }); });
    p.on('close', (code) => { clearTimeout(t); resolve({ code, out, err }); });
    if (input) p.stdin.end(input); else p.stdin.end();
  });
}

const defaults = { github: 'https://api.github.com', gitlab: 'https://gitlab.com/api/v4' };
export const apiBase = (forge, base) => (base || defaults[forge]).replace(/\/$/, '');

export function parseRepoUrl(url) {
  const u = new URL(url);
  const project = u.pathname.replace(/^\/|\.git$|\/$/g, '');
  const forge = /gitlab/i.test(u.host) ? 'gitlab' : 'github';
  return { forge, project, host: u.host };
}

async function api(forge, base, token, p, opts = {}) {
  const headers = { accept: 'application/json', 'content-type': 'application/json', 'user-agent': 'GuardianAngel' };
  if (forge === 'github') { headers.authorization = `Bearer ${token}`; headers['x-github-api-version'] = '2022-11-28'; }
  else headers['private-token'] = token;
  const res = await fetch(apiBase(forge, base) + p, { ...opts, headers, signal: AbortSignal.timeout(30000) });
  const txt = await res.text(); let j; try { j = JSON.parse(txt); } catch { j = txt; }
  if (!res.ok) throw Object.assign(new Error(`${forge} API ${res.status}: ${(j && j.message) || String(txt).slice(0, 200)}`), { status: res.status >= 500 ? 502 : 400 });
  return { data: j, headers: res.headers };
}

/** Bulk import: every repo the token can see (paged, up to 1000). */
export async function listRepos(forge, base, token) {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const p = forge === 'github' ? `/user/repos?per_page=100&page=${page}&sort=pushed` : `/projects?membership=true&per_page=100&page=${page}&order_by=last_activity_at&archived=false`;
    const { data } = await api(forge, base, token, p);
    for (const r of data) out.push(forge === 'github'
      ? { name: r.full_name, url: r.clone_url, project: r.full_name, default_branch: r.default_branch, private: r.private, language: r.language, pushed: r.pushed_at }
      : { name: r.path_with_namespace, url: r.http_url_to_repo, project: r.path_with_namespace, default_branch: r.default_branch || 'main', private: r.visibility !== 'public', language: '', pushed: r.last_activity_at });
    if (data.length < 100) break;
  }
  return out;
}

export async function whoami(forge, base, token) {
  const { data } = await api(forge, base, token, forge === 'github' ? '/user' : '/user');
  return data.login || data.username;
}

function gitAuthEnv(forge, token) {
  if (!token) return cleanEnv();
  // nosemgrep: node_username — fixed usernames GitHub/GitLab require for token-over-HTTPS git auth, not credentials
  const user = forge === 'github' ? 'x-access-token' : 'oauth2';
  return cleanEnv({ GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'http.extraHeader', GIT_CONFIG_VALUE_0: 'Authorization: Basic ' + Buffer.from(`${user}:${token}`).toString('base64') });
}

/** Fast path: cached partial clone; later runs only fetch + hard reset (seconds, not minutes). */
export async function syncWorktree(repo, token, dir) {
  const env = gitAuthEnv(repo.forge, token);
  if (fs.existsSync(path.join(dir, '.git'))) {
    let r = await sh('git', ['fetch', '--depth', '50', 'origin', repo.default_branch], { cwd: dir, env });
    if (r.code) throw new Error('git fetch failed: ' + r.err.slice(0, 400));
    await sh('git', ['checkout', '-f', repo.default_branch], { cwd: dir, env });
    r = await sh('git', ['reset', '--hard', `origin/${repo.default_branch}`], { cwd: dir, env });
    await sh('git', ['clean', '-fdx', '-e', 'node_modules', '-e', '.venv', '-e', 'target', '-e', '.gradle'], { cwd: dir, env });
    return { cached: true };
  }
  fs.mkdirSync(path.dirname(dir), { recursive: true });
  const r = await sh('git', ['clone', '--depth', '50', '--filter=blob:none', '--single-branch', '--branch', repo.default_branch, repo.url, dir], { env, timeout: 900000 });
  if (r.code) throw new Error('git clone failed: ' + r.err.replace(/Authorization: Basic \S+/g, '***').slice(0, 400));
  return { cached: false };
}

export async function commitAndPush(repo, token, dir, branch, message) {
  const env = gitAuthEnv(repo.forge, token);
  const id = ['-c', 'user.name=GuardianAngel', '-c', 'user.email=guardianangel@users.noreply.local'];
  await sh('git', ['checkout', '-B', branch], { cwd: dir, env });
  await sh('git', ['add', '-A'], { cwd: dir, env });
  const c = await sh('git', [...id, 'commit', '-m', message], { cwd: dir, env });
  if (c.code) throw new Error('git commit failed: ' + (c.out + c.err).slice(0, 300));
  const p = await sh('git', ['push', '-f', 'origin', `HEAD:refs/heads/${branch}`], { cwd: dir, env });
  if (p.code) throw new Error('git push failed: ' + p.err.slice(0, 300));
  const sha = (await sh('git', ['rev-parse', 'HEAD'], { cwd: dir })).out.trim();
  await sh('git', ['checkout', '-f', repo.default_branch], { cwd: dir, env });
  return sha;
}

export async function openChangeRequest(repo, token, { branch, title, body }) {
  if (repo.forge === 'github') {
    const { data } = await api('github', repo.api_base, token, `/repos/${repo.project}/pulls`, { method: 'POST', body: JSON.stringify({ title, body, head: branch, base: repo.default_branch, maintainer_can_modify: true }) })
      .catch(async (e) => { if (/422/.test(e.message)) { const { data } = await api('github', repo.api_base, token, `/repos/${repo.project}/pulls?head=${encodeURIComponent(repo.project.split('/')[0] + ':' + branch)}&state=open`); if (data[0]) return { data: data[0] }; } throw e; });
    api('github', repo.api_base, token, `/repos/${repo.project}/issues/${data.number}/labels`, { method: 'POST', body: JSON.stringify({ labels: ['security', 'guardianangel'] }) }).catch(() => {});
    return { url: data.html_url, number: data.number };
  }
  const pid = encodeURIComponent(repo.project);
  const { data } = await api('gitlab', repo.api_base, token, `/projects/${pid}/merge_requests`, { method: 'POST', body: JSON.stringify({ source_branch: branch, target_branch: repo.default_branch, title, description: body, labels: 'security,guardianangel', remove_source_branch: true }) })
    .catch(async (e) => { if (/409/.test(e.message)) { const { data } = await api('gitlab', repo.api_base, token, `/projects/${pid}/merge_requests?source_branch=${encodeURIComponent(branch)}&state=opened`); if (data[0]) return { data: data[0] }; } throw e; });
  return { url: data.web_url, number: data.iid };
}

export async function installWebhook(repo, token, publicUrl, secret) {
  if (repo.forge === 'github') {
    const { data } = await api('github', repo.api_base, token, `/repos/${repo.project}/hooks`, { method: 'POST', body: JSON.stringify({ name: 'web', active: true, events: ['push', 'pull_request'], config: { url: `${publicUrl}/hooks/github`, content_type: 'json', secret, insecure_ssl: '0' } }) });
    return data.id;
  }
  const { data } = await api('gitlab', repo.api_base, token, `/projects/${encodeURIComponent(repo.project)}/hooks`, { method: 'POST', body: JSON.stringify({ url: `${publicUrl}/hooks/gitlab`, token: secret, push_events: true, merge_requests_events: true, enable_ssl_verification: true }) });
  return data.id;
}

export function verifyGithubSig(raw, header, secret) {
  if (!header || !secret) return false;
  const exp = 'sha256=' + crypto.createHmac('sha256', secret).update(raw).digest('hex');
  return exp.length === header.length && crypto.timingSafeEqual(Buffer.from(exp), Buffer.from(header));
}
export function verifyGitlabToken(header, secret) {
  if (!header || !secret) return false;
  const a = Buffer.from(header), b = Buffer.from(secret);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
