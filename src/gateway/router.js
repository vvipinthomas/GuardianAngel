// Model routing: aliases → ordered deployments, automatic fallback on 429/5xx/timeouts,
// cost-aware ordering, per-key RPM/TPM limits, hard budgets, privacy-aware routing
// (requests that carried PII can be pinned to zero-retention or local providers),
// and an in-memory-only response cache (never written to disk).
import { all, get, run, now, setting } from '../db.js';
import { open, sha256 } from '../crypto.js';
import { chat, embeddings } from './providers.js';
import { applyGuardrails, restore, streamRestorer, rulesFor, runRules, ruleBlockError, scrubEmbeddingInput } from './guardrails.js';
import { enforceAccess, allowedBy, charge } from './budgets.js';
import { security } from '../security.js';

const windows = new Map(); // keyId -> [{t, tok}]
function rateCheck(k, estTok) {
  const w = (windows.get(k.id) || []).filter((x) => x.t > now() - 60000);
  if (k.rpm && w.length >= k.rpm) throw err(429, `Rate limit: ${k.rpm} requests/min for this key`);
  const tok = w.reduce((a, b) => a + b.tok, 0);
  if (k.tpm && tok + estTok > k.tpm) throw err(429, `Token limit: ${k.tpm} tokens/min for this key`);
  w.push({ t: now(), tok: estTok }); windows.set(k.id, w);
}
const err = (s, m, code) => Object.assign(new Error(m), { status: s, code });
const estimate = (msgs) => Math.ceil(JSON.stringify(msgs).length / 4);

const cache = new Map(); const CACHE_MAX = 500;
function cacheGet(h) { const c = cache.get(h); if (c && c.exp > now()) return c.v; cache.delete(h); return null; }
function cachePut(h, v) { if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value); cache.set(h, { v, exp: now() + (setting('policy', {}).cacheTtlSec || 600) * 1000 }); }

// Cloud regions physically in Canada. "canada" in the allowed-regions policy expands to all of them (and also matches a
// provider whose region is set to "canada", e.g. a self-hosted model in a Canadian data centre).
export const CANADA_REGIONS = ['canada', 'ca-central-1', 'ca-west-1', 'canadacentral', 'canadaeast', 'northamerica-northeast1', 'northamerica-northeast2', 'ca-toronto-1', 'ca-montreal-1', 'ca-tor', 'ca-mon'];
export function expandRegions(list = []) {
  const out = new Set();
  for (const r of list) { const v = String(r).trim().toLowerCase(); if (!v) continue; if (v === 'canada' || v === 'ca') CANADA_REGIONS.forEach((x) => out.add(x)); else out.add(v); }
  return out;
}

export function deploymentsFor(alias, { piiPresent = false } = {}) {
  const policy = setting('policy', {});
  let rows = all(`SELECT r.*, p.name pname, p.kind, p.base_url, p.key_sealed, p.extra, p.region, p.zero_retention, p.id pid
    FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.alias=? AND r.enabled=1 AND p.enabled=1 ORDER BY r.ord`, alias);
  // Data residency fails CLOSED: with a region policy, a provider whose region is unset or elsewhere is never used.
  if (policy.allowedRegions?.length) { const ok = expandRegions(policy.allowedRegions); rows = rows.filter((r) => r.region && ok.has(String(r.region).trim().toLowerCase())); }
  if (piiPresent && policy.piiOnlyZeroRetention) rows = rows.filter((r) => r.zero_retention || ['ollama', 'lmstudio', 'vllm'].includes(r.kind));
  if (policy.routing === 'cost') rows.sort((a, b) => (a.in_cost + a.out_cost) - (b.in_cost + b.out_cost));
  return rows;
}

export function listAliases(k) {
  const lists = k ? allowedBy(k) : [];
  return all('SELECT DISTINCT alias FROM routes WHERE enabled=1').map((r) => r.alias).filter((a) => lists.every((l) => l.includes(a)));
}

// scope = { userEmail, teamId } from enforceAccess; hits = custom guardrail rules that matched.
function record(k, d, usage, latency, status, redactions, blocked, cached, scope = null, hits = []) {
  const inT = usage.prompt_tokens || 0, outT = usage.completion_tokens || 0;
  const cost = d && d.in_cost !== undefined ? (inT * d.in_cost + outT * d.out_cost) / 1e6 : 0;
  run('INSERT INTO spend(ts,key_id,alias,provider,model,in_tok,out_tok,cost,latency,status,redactions,blocked,cache,user_email,team_id,guardrails) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    now(), k.id, d?.alias || '', d?.pname || '', d?.upstream || '', inT, outT, cost, latency, status, redactions, blocked || null, cached ? 1 : 0,
    scope?.userEmail || null, scope?.teamId || null, hits?.length ? JSON.stringify([...new Set(hits)]) : null);
  if (cost && String(k.id).startsWith('k_')) run('UPDATE vkeys SET spent=spent+? WHERE id=?', cost, k.id);
  if (cost && String(k.id).startsWith('agent:')) run('UPDATE agents SET spent=spent+? WHERE id=?', cost, k.id.slice(6));
  charge(scope, cost);
  return cost;
}

function promptChars(messages) {
  let n = 0;
  for (const m of messages) n += typeof m.content === 'string' ? m.content.length : Array.isArray(m.content) ? m.content.reduce((a, c) => a + (c.type === 'text' ? String(c.text || '').length : 0), 0) : 0;
  return n;
}

/**
 * Core completion. `k` is a virtual key row (or a synthetic agent key).
 * onStream(chunkObj) is called for streaming; returns final JSON otherwise.
 */
export async function complete(k, body, { onStream, signal } = {}) {
  const alias = body.model;
  if (!alias) throw err(400, 'model is required');
  if (!Array.isArray(body.messages)) throw err(400, 'messages must be an array');
  const scope = enforceAccess(k, alias);
  const maxChars = security().maxPromptChars;
  if (maxChars && promptChars(body.messages) > maxChars) throw err(413, `Prompt is longer than the ${maxChars.toLocaleString('en-US')}-character limit set in the security policy`, 'prompt_too_long');
  const rules = rulesFor(all, scope.guardrails);

  let g;
  const t0 = now();
  try { g = applyGuardrails(body.messages, k.profile || 'strict', rules, { piiFloor: security().piiAlwaysProtect }); }
  catch (e) { record(k, { alias }, {}, now() - t0, e.status || 400, 0, e.code, false, scope, e.hits); throw e; }
  rateCheck(k, estimate(g.messages) + (body.max_tokens || 512));

  const deps = deploymentsFor(alias, { piiPresent: g.redactions > 0 });
  if (!deps.length) throw err(404, `No enabled deployment for model "${alias}" that satisfies policy`);

  // Output rules run on the restored text the caller will see. Returns hit names; throws on a block.
  const checkOutput = (data, d, usage, cached) => {
    const hits = [];
    for (const ch of data.choices || []) {
      if (!ch.message?.content) continue;
      const r = runRules(ch.message.content, rules, 'output'); hits.push(...r.hits);
      if (r.blocked) { record(k, d, usage, now() - t0, 400, g.redactions, 'guardrail_output_blocked', cached, scope, [...g.ruleHits, ...hits]); throw ruleBlockError(r.blocked, 'output'); }
      ch.message.content = r.text;
    }
    return hits;
  };

  const cacheable = !body.stream && (body.temperature === 0) && !body.tools;
  const ck = cacheable ? sha256(JSON.stringify([alias, g.messages, body.max_tokens, body.response_format])) : null;
  if (ck) { const c = cacheGet(ck); if (c) { const data = structuredClone(c); for (const ch of data.choices) if (ch.message?.content) ch.message.content = restore(ch.message.content, g.vault); const oh = checkOutput(data, null, {}, true); record(k, deps[0], {}, now() - t0, 200, g.redactions, null, true, scope, [...g.ruleHits, ...oh]); return data; } }

  const req = { ...body, messages: g.messages };
  let lastErr;
  for (const d of deps) {
    const key = d.key_sealed ? open(d.key_sealed, 'provider:' + d.pid) : '';
    try {
      const ctl = new AbortController(); const to = setTimeout(() => ctl.abort(), (setting('policy', {}).timeoutSec || 120) * 1000);
      signal?.addEventListener('abort', () => ctl.abort());
      const r = await chat({ kind: d.kind, base_url: d.base_url, extra: d.extra }, key, d.upstream, req, ctl.signal);
      if (r.type === 'json') {
        clearTimeout(to);
        if (ck) cachePut(ck, r.data);
        const data = structuredClone(r.data); data.model = alias;
        for (const ch of data.choices || []) {
          if (ch.message?.content) ch.message.content = restore(ch.message.content, g.vault);
          for (const tc of ch.message?.tool_calls || []) tc.function.arguments = restore(tc.function.arguments, g.vault);
        }
        const oh = checkOutput(data, d, r.usage, false);
        const hits = [...g.ruleHits, ...oh];
        const cost = record(k, d, r.usage, now() - t0, 200, g.redactions, null, false, scope, hits);
        data.guardianangel = { provider: d.pname, deployment: d.upstream, redactions: g.redactions, cost_usd: +cost.toFixed(6), ...(hits.length ? { guardrails: [...new Set(hits)] } : {}) };
        return data;
      }
      // Streaming: output rules see the restored text so far. Redact/flag apply per chunk; a block
      // ends the stream at the point the match is detected (earlier chunks have already been sent).
      const rs = streamRestorer(g.vault); const oRules = rules.filter((x) => x.stage !== 'input');
      const toolRs = new Map(); // tool-call index -> restorer for its streamed arguments
      let seen = '', outHits = [], stopped = null;
      for await (const c of r.iter()) {
        c.model = alias;
        for (const ch of c.choices || []) {
          for (const tc of ch.delta?.tool_calls || []) {
            if (typeof tc.function?.arguments !== 'string') continue;
            const key = tc.index ?? 0; if (!toolRs.has(key)) toolRs.set(key, streamRestorer(g.vault));
            tc.function.arguments = toolRs.get(key).push(tc.function.arguments);
          }
          if (!ch.delta?.content) continue;
          let piece = rs.push(ch.delta.content);
          if (oRules.length) {
            const whole = runRules(seen + piece, oRules, 'output');
            if (whole.blocked) { stopped = whole.blocked; outHits.push(...whole.hits); break; }
            const pr = runRules(piece, oRules, 'output'); outHits.push(...whole.hits); piece = pr.text; seen += piece;
          }
          ch.delta.content = piece;
        }
        if (stopped) break;
        onStream?.(c);
      }
      if (stopped) {
        ctl.abort();
        onStream?.({ object: 'chat.completion.chunk', model: alias, choices: [{ index: 0, delta: {}, finish_reason: 'content_filter' }], guardianangel: { blocked_by: stopped.name } });
      } else {
        for (const [index, trs] of toolRs) { const t = trs.flush(); if (t) onStream?.({ object: 'chat.completion.chunk', model: alias, choices: [{ index: 0, delta: { tool_calls: [{ index, function: { arguments: t } }] }, finish_reason: null }] }); }
        const tail = rs.flush(); if (tail) onStream?.({ object: 'chat.completion.chunk', model: alias, choices: [{ index: 0, delta: { content: oRules.length ? runRules(tail, oRules, 'output').text : tail }, finish_reason: null }] });
      }
      clearTimeout(to);
      record(k, d, r.usage || {}, now() - t0, stopped ? 400 : 200, g.redactions, stopped ? 'guardrail_output_blocked' : null, false, scope, [...g.ruleHits, ...outHits]);
      return { streamed: true, usage: r.usage };
    } catch (e) {
      if (e.code === 'guardrail_output_blocked') throw e; // a policy decision, already recorded — never retried on another deployment
      lastErr = e;
      const retriable = !e.status || e.status === 429 || e.status >= 500 || e.name === 'AbortError';
      record(k, d, {}, now() - t0, e.status || 599, g.redactions, retriable ? 'fallback' : 'error', false, scope);
      if (!retriable) break;
    }
  }
  throw err(lastErr?.status && lastErr.status < 500 ? lastErr.status : 502, `All deployments failed for "${alias}": ${lastErr?.message || 'unknown'}`);
}

/** Embeddings get the same protection as chat: size limit, custom rules, secret blocking, PII pseudonymisation,
 * rate limits and privacy-aware routing. */
export async function embed(k, body) {
  if (!body.model) throw err(400, 'model is required');
  if (typeof body.input !== 'string' && !Array.isArray(body.input)) throw err(400, 'input must be a string or an array');
  const scope = enforceAccess(k, body.model);
  const texts = [].concat(body.input).filter((x) => typeof x === 'string');
  const maxChars = security().maxPromptChars;
  if (maxChars && texts.reduce((a, t) => a + t.length, 0) > maxChars) throw err(413, `Input is longer than the ${maxChars.toLocaleString('en-US')}-character limit set in the security policy`, 'prompt_too_long');
  const rules = rulesFor(all, scope.guardrails);
  const t0 = now();
  let g;
  try { g = scrubEmbeddingInput(body.input, k.profile || 'strict', rules, { piiFloor: security().piiAlwaysProtect }); }
  catch (e) { record(k, { alias: body.model }, {}, now() - t0, e.status || 400, 0, e.code, false, scope, e.hits); throw e; }
  rateCheck(k, Math.ceil(texts.reduce((a, t) => a + t.length, 0) / 4));
  const deps = deploymentsFor(body.model, { piiPresent: g.redactions > 0 });
  if (!deps.length) throw err(404, `No enabled deployment for model "${body.model}" that satisfies policy`);
  const d = deps[0];
  const r = await embeddings({ kind: d.kind, base_url: d.base_url }, d.key_sealed ? open(d.key_sealed, 'provider:' + d.pid) : '', d.upstream, { ...body, input: g.input });
  record(k, d, { prompt_tokens: r.usage?.prompt_tokens || 0 }, now() - t0, 200, g.redactions, null, false, scope, g.ruleHits);
  return { ...r, model: body.model, guardianangel: { provider: d.pname, redactions: g.redactions } };
}

export function agentKey(agent) {
  return { id: 'agent:' + agent.id, models: '[]', budget: agent.budget, spent: agent.spent, rpm: 120, tpm: 400000, profile: 'balanced' };
}
