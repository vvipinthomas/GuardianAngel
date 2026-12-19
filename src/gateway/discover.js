// Provider connection test, model discovery and model loading (LM Studio, Ollama, vLLM and any OpenAI-compatible
// server; plus the cloud APIs that can list models).
//
// Local servers are the usual trouble: inside Docker, "localhost" is the GuardianAngel container itself, not the
// machine LM Studio or Ollama runs on. Discovery therefore tries the address as given AND the host-machine alias
// (host.docker.internal), with and without the /v1 suffix, and reports which one works so the console can save it.
import fs from 'node:fs';
import { PRESETS, chat } from './providers.js';
import { assertSafeUrl } from '../mcp/gateway.js';

const LOCAL_NAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0']);
export const inContainer = () => process.env.GA_IN_CONTAINER === '1' || fs.existsSync('/.dockerenv') || !!process.env.KUBERNETES_SERVICE_HOST;
const trim = (u) => String(u || '').trim().replace(/\/+$/, '');
const rootOf = (base) => trim(base).replace(/\/(v1|api|v1beta)$/, ''); // server root (Ollama /api/*, LM Studio /api/v1/*)

/** Candidate base URLs to try, most likely first. */
export function candidates(kind, raw) {
  let base = trim(raw || PRESETS[kind]?.base || '');
  if (!base) return [];
  if (!/^https?:\/\//i.test(base)) base = 'http://' + base;
  const out = [];
  const add = (u) => { if (!out.includes(u)) out.push(u); };
  const local = PRESETS[kind]?.local || kind === 'custom';
  const withV1 = (u) => (/\/v1$/.test(u) || !local ? [u] : [u + '/v1', u]);
  const hosts = [base];
  try {
    const u = new URL(base);
    if (LOCAL_NAMES.has(u.hostname) && inContainer()) { const h = new URL(base); h.hostname = 'host.docker.internal'; hosts.unshift(trim(h.toString())); }
    if (u.hostname === 'host.docker.internal' && !inContainer()) { const h = new URL(base); h.hostname = 'localhost'; hosts.unshift(trim(h.toString())); }
  } catch { return []; }
  for (const h of hosts) for (const c of withV1(h)) add(c);
  return out;
}

function why(e, url, kind) {
  const code = e?.cause?.code || e?.code || (e?.name === 'TimeoutError' ? 'TIMEOUT' : '');
  let host = ''; try { host = new URL(url).hostname; } catch {}
  const app = kind === 'ollama' ? 'Ollama' : kind === 'lmstudio' ? 'LM Studio' : 'the model server';
  const start = kind === 'ollama' ? 'run "ollama serve" (or start the Ollama app)' : kind === 'lmstudio' ? 'open LM Studio → Developer → Start server' : 'start it';
  if (code === 'ECONNREFUSED') {
    if (LOCAL_NAMES.has(host) && inContainer()) return `Nothing listens on ${host} inside the GuardianAngel container. Use http://host.docker.internal:<port> to reach ${app} on this computer.`;
    if (host === 'host.docker.internal') return `${app} is not reachable on this computer. Is it running? ${start}.${kind === 'ollama' ? ' On Linux Docker, also let it listen beyond localhost: OLLAMA_HOST=0.0.0.0.' : kind === 'lmstudio' ? ' On Linux Docker, also turn on "Serve on Local Network" in LM Studio.' : ''}`;
    return `Connection refused by ${host}. Is ${app} running and listening on that port? ${start}.`;
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return host === 'host.docker.internal' ? 'host.docker.internal does not resolve here (GuardianAngel is not running in Docker Desktop). Use http://localhost:<port>, or add extra_hosts: host.docker.internal:host-gateway on Linux.' : `Host ${host} not found (DNS).`;
  if (code === 'TIMEOUT' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'ETIMEDOUT') return `No answer from ${host} in time. Check the address, port and any firewall between GuardianAngel and ${app}.`;
  if (code === 'ECONNRESET' || code === 'EPROTO' || ['wrong version number', 'ssl'].some((w) => String(e?.message).toLowerCase().includes(w))) return 'The connection broke during setup: http vs https mismatch? Local servers normally use plain http://.';
  if (e?.status === 401 || e?.status === 403) return 'The server refused the API key (401/403). Check the key, or leave it empty for local servers that need none.';
  if (e?.status === 404) return 'Reached the server, but it has no model list at this path. Check the base URL (OpenAI-compatible servers usually end in /v1).';
  const detail = [e?.message, e?.cause?.message].filter((x) => x && x !== 'fetch failed').join(': ');
  return detail || `Could not reach ${host || 'the server'} (${code || 'network error'}).`;
}

async function getJson(url, headers = {}, ms = 8000) {
  const r = await fetch(url, { headers, signal: AbortSignal.timeout(ms), redirect: 'error' });
  if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status} from ${url}`), { status: r.status });
  return r.json();
}

/** List models at one base URL for one provider kind. Returns [{ id, name?, type?, loaded?, context?, size? }]. */
async function listAt(kind, base, key) {
  const style = PRESETS[kind]?.style || 'openai';
  const auth = key ? { authorization: `Bearer ${key}` } : {};
  if (kind === 'lmstudio') {
    try { // LM Studio 0.4+ REST API: load state, size, context
      const j = await getJson(`${rootOf(base)}/api/v1/models`, auth);
      if (Array.isArray(j.models)) return j.models.map((m) => ({ id: m.key, name: m.display_name, type: m.type === 'embedding' ? 'embeddings' : m.type, loaded: (m.loaded_instances || []).length > 0, context: m.max_context_length, size: m.size_bytes }));
    } catch (e) { if (!e.status) throw e; }
    try {
      const j = await getJson(`${rootOf(base)}/api/v0/models`, auth);
      if (Array.isArray(j.data)) return j.data.map((m) => ({ id: m.id, type: m.type, loaded: m.state === 'loaded', context: m.max_context_length }));
    } catch (e) { if (!e.status) throw e; }
  }
  if (kind === 'ollama') {
    try {
      const [tags, ps] = await Promise.all([getJson(`${rootOf(base)}/api/tags`), getJson(`${rootOf(base)}/api/ps`).catch(() => ({ models: [] }))]);
      const live = new Set((ps.models || []).map((m) => m.name));
      if (Array.isArray(tags.models)) return tags.models.map((m) => ({ id: m.name, name: m.name, type: /embed/i.test(m.name) ? 'embeddings' : 'llm', loaded: live.has(m.name), size: m.size }));
    } catch (e) { if (!e.status) throw e; }
  }
  if (style === 'anthropic') {
    const j = await getJson(`${trim(base)}/v1/models?limit=100`, { 'x-api-key': key || '', 'anthropic-version': '2023-06-01' });
    return (j.data || []).map((m) => ({ id: m.id, name: m.display_name, type: 'llm' }));
  }
  if (style === 'gemini') {
    const j = await getJson(`${trim(base)}/models?pageSize=200`, { 'x-goog-api-key': key || '' });
    return (j.models || []).map((m) => ({ id: String(m.name).replace(/^models\//, ''), name: m.displayName, type: (m.supportedGenerationMethods || []).includes('embedContent') ? 'embeddings' : 'llm', context: m.inputTokenLimit }));
  }
  if (style === 'azure' || style === 'bedrock') return null; // deployments are not listable with an inference key: enter them by hand
  const j = await getJson(`${trim(base)}/models`, auth);
  const arr = Array.isArray(j.data) ? j.data : Array.isArray(j) ? j : [];
  return arr.map((m) => ({ id: m.id, type: /embed/i.test(m.id) ? 'embeddings' : 'llm' }));
}

/**
 * Connection test + model discovery. Tries every candidate address and returns the first that answers:
 * { ok, base, changed, models, ms, tried:[{base,error}], hint }
 */
export async function discover({ kind, base_url, key }) {
  if (!PRESETS[kind]) throw Object.assign(new Error('Unknown provider kind'), { status: 400 });
  const tried = [];
  for (const base of candidates(kind, base_url)) {
    const t0 = Date.now();
    try {
      await assertSafeUrl(base, 'model server'); // never cloud metadata / link-local
      const models = await listAt(kind, base, key);
      return { ok: true, base, changed: trim(base) !== trim(base_url || PRESETS[kind].base), models: models || [], listable: models !== null, ms: Date.now() - t0, tried };
    } catch (e) {
      tried.push({ base, error: why(e, base, kind) });
      if (e.status === 401 || e.status === 403) break; // the server is right; the key is wrong
    }
  }
  return { ok: false, models: [], tried, hint: tried[0]?.error || 'No address to try: enter the base URL.' };
}

/**
 * Load a model into memory so the first real request is not slowed (or timed out) by a cold load.
 * LM Studio: REST load API (JIT completion as fallback). Ollama: empty generate with keep_alive. Others: no-op.
 */
export async function loadModel({ kind, base, key, model, ttlMin = 60 }) {
  await assertSafeUrl(base, 'model server');
  const auth = key ? { authorization: `Bearer ${key}` } : {};
  const t0 = Date.now(), long = AbortSignal.timeout(10 * 60 * 1000);
  const post = (url, body) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...auth }, body: JSON.stringify(body), signal: long, redirect: 'error' });
  if (kind === 'ollama') {
    const r = await post(`${rootOf(base)}/api/generate`, { model, keep_alive: `${ttlMin}m` });
    if (!r.ok) throw Object.assign(new Error(`Ollama could not load ${model}: ${(await r.text()).slice(0, 300)}`), { status: 502 });
    await r.text(); return { loaded: true, ms: Date.now() - t0, how: 'ollama' };
  }
  if (kind === 'lmstudio') {
    const r = await post(`${rootOf(base)}/api/v1/models/load`, { model });
    if (r.ok) { await r.text(); return { loaded: true, ms: Date.now() - t0, how: 'lmstudio' }; }
    if (r.status !== 404) throw Object.assign(new Error(`LM Studio could not load ${model}: ${(await r.text()).slice(0, 300)}`), { status: 502 });
    // older LM Studio: a 1-token completion triggers just-in-time loading
    const c = await post(`${trim(base)}/chat/completions`, { model, messages: [{ role: 'user', content: 'hi' }], max_tokens: 1, ttl: ttlMin * 60 });
    if (!c.ok) throw Object.assign(new Error(`LM Studio could not load ${model}: ${(await c.text()).slice(0, 300)}`), { status: 502 });
    await c.text(); return { loaded: true, ms: Date.now() - t0, how: 'jit' };
  }
  return { loaded: false, ms: 0, how: 'none' };
}

/** End-to-end test: one short chat completion through the same adapter the gateway uses. */
export async function testChat(provider, key, model) {
  const t0 = Date.now();
  const r = await chat(provider, key, model, { messages: [{ role: 'user', content: 'Reply with the single word: OK' }], max_tokens: 64, temperature: 0 }, AbortSignal.timeout(5 * 60 * 1000));
  const msg = r.data?.choices?.[0]?.message || {};
  const text = String(msg.content || msg.reasoning_content || '').trim();
  return { ok: true, ms: Date.now() - t0, reply: text.slice(0, 200), usage: r.usage || {} };
}
