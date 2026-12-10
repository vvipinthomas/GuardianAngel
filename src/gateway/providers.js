// Provider adapters. Everything is normalised to the OpenAI Chat Completions shape
// (the de-facto standard contract), so any OpenAI SDK can point at GuardianAngel.
import crypto from 'node:crypto';

export const PRESETS = {
  openai: { label: 'OpenAI', base: 'https://api.openai.com/v1', style: 'openai' },
  anthropic: { label: 'Anthropic', base: 'https://api.anthropic.com', style: 'anthropic' },
  gemini: { label: 'Google Gemini', base: 'https://generativelanguage.googleapis.com/v1beta', style: 'gemini' },
  azure: { label: 'Azure OpenAI', base: 'https://YOUR-RESOURCE.openai.azure.com', style: 'azure' },
  bedrock: { label: 'AWS Bedrock (Converse)', base: 'https://bedrock-runtime.us-east-1.amazonaws.com', style: 'bedrock' },
  groq: { label: 'Groq', base: 'https://api.groq.com/openai/v1', style: 'openai' },
  mistral: { label: 'Mistral', base: 'https://api.mistral.ai/v1', style: 'openai' },
  deepseek: { label: 'DeepSeek', base: 'https://api.deepseek.com/v1', style: 'openai' },
  xai: { label: 'xAI', base: 'https://api.x.ai/v1', style: 'openai' },
  together: { label: 'Together AI', base: 'https://api.together.xyz/v1', style: 'openai' },
  fireworks: { label: 'Fireworks', base: 'https://api.fireworks.ai/inference/v1', style: 'openai' },
  openrouter: { label: 'OpenRouter', base: 'https://openrouter.ai/api/v1', style: 'openai' },
  cerebras: { label: 'Cerebras', base: 'https://api.cerebras.ai/v1', style: 'openai' },
  perplexity: { label: 'Perplexity', base: 'https://api.perplexity.ai', style: 'openai' },
  ollama: { label: 'Ollama (local)', base: 'http://host.docker.internal:11434/v1', style: 'openai', local: true },
  lmstudio: { label: 'LM Studio (local)', base: 'http://host.docker.internal:1234/v1', style: 'openai', local: true },
  vllm: { label: 'vLLM (self-hosted)', base: 'http://vllm:8000/v1', style: 'openai', local: true },
  custom: { label: 'Any OpenAI-compatible', base: '', style: 'openai' },
};

async function* sse(res) {
  const dec = new TextDecoder(); let buf = '';
  for await (const chunk of res.body) {
    buf += dec.decode(chunk, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1);
      if (line.startsWith('data:')) yield line.slice(5).trim();
    }
  }
  if (buf.startsWith('data:')) yield buf.slice(5).trim();
}

async function upstreamError(res) {
  let t = ''; try { t = (await res.text()).slice(0, 600); } catch {}
  const e = new Error(`Upstream ${res.status}: ${t}`); e.status = res.status; e.upstream = true; return e;
}

const chunkOf = (id, model, delta, finish = null) => ({ id, object: 'chat.completion.chunk', created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, delta, finish_reason: finish }] });

// ---------- OpenAI-compatible ----------
async function openaiChat(p, key, model, body, signal) {
  const url = p.style === 'azure'
    ? `${p.base_url.replace(/\/$/, '')}/openai/deployments/${encodeURIComponent(model)}/chat/completions?api-version=${encodeURIComponent(p.extra.apiVersion || '2024-10-21')}`
    : `${p.base_url.replace(/\/$/, '')}/chat/completions`;
  const headers = { 'content-type': 'application/json' };
  if (key) { if (p.style === 'azure') headers['api-key'] = key; else headers.authorization = `Bearer ${key}`; }
  const payload = { ...body, model };
  if (body.stream) payload.stream_options = { include_usage: true };
  const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(payload), signal });
  if (!res.ok) throw await upstreamError(res);
  if (!body.stream) { const j = await res.json(); return { type: 'json', data: j, usage: j.usage || {} }; }
  const usage = {};
  return { type: 'stream', usage, async *iter() {
    for await (const d of sse(res)) { if (d === '[DONE]') break; let j; try { j = JSON.parse(d); } catch { continue; } if (j.usage) Object.assign(usage, j.usage); if (j.choices?.length) yield j; }
  } };
}

// ---------- Anthropic Messages ----------
function toAnthropic(body, model) {
  const sys = []; const msgs = [];
  for (const m of body.messages) {
    if (m.role === 'system') { sys.push(typeof m.content === 'string' ? m.content : m.content.map((c) => c.text).join('\n')); continue; }
    if (m.role === 'tool') { msgs.push({ role: 'user', content: [{ type: 'tool_result', tool_use_id: m.tool_call_id, content: String(m.content) }] }); continue; }
    if (m.role === 'assistant' && m.tool_calls?.length) {
      const c = []; if (m.content) c.push({ type: 'text', text: m.content });
      for (const t of m.tool_calls) c.push({ type: 'tool_use', id: t.id, name: t.function.name, input: safeJson(t.function.arguments) });
      msgs.push({ role: 'assistant', content: c }); continue;
    }
    msgs.push({ role: m.role, content: typeof m.content === 'string' ? m.content : m.content.map((c) => c.type === 'text' ? { type: 'text', text: c.text } : c) });
  }
  // merge consecutive same-role turns (Anthropic requires alternation)
  const merged = [];
  for (const m of msgs) {
    const last = merged[merged.length - 1];
    if (last && last.role === m.role) { last.content = [...asBlocks(last.content), ...asBlocks(m.content)]; } else merged.push(m);
  }
  const out = { model, messages: merged, max_tokens: body.max_tokens || body.max_completion_tokens || 4096 };
  if (sys.length) out.system = sys.join('\n\n');
  if (body.temperature != null) out.temperature = body.temperature;
  if (body.top_p != null) out.top_p = body.top_p;
  if (body.stop) out.stop_sequences = [].concat(body.stop);
  if (body.tools?.length) out.tools = body.tools.map((t) => ({ name: t.function.name, description: t.function.description || '', input_schema: t.function.parameters || { type: 'object', properties: {} } }));
  return out;
}
const asBlocks = (c) => typeof c === 'string' ? [{ type: 'text', text: c }] : c;
const safeJson = (s) => { try { return typeof s === 'string' ? JSON.parse(s || '{}') : (s || {}); } catch { return {}; } };
const stopMap = { end_turn: 'stop', max_tokens: 'length', stop_sequence: 'stop', tool_use: 'tool_calls' };

async function anthropicChat(p, key, model, body, signal) {
  const payload = toAnthropic(body, model); if (body.stream) payload.stream = true;
  const res = await fetch(`${p.base_url.replace(/\/$/, '')}/v1/messages`, { method: 'POST', signal,
    headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' }, body: JSON.stringify(payload) });
  if (!res.ok) throw await upstreamError(res);
  if (!body.stream) {
    const j = await res.json();
    const text = j.content.filter((c) => c.type === 'text').map((c) => c.text).join('');
    const tool_calls = j.content.filter((c) => c.type === 'tool_use').map((c) => ({ id: c.id, type: 'function', function: { name: c.name, arguments: JSON.stringify(c.input) } }));
    const usage = { prompt_tokens: j.usage.input_tokens, completion_tokens: j.usage.output_tokens, total_tokens: j.usage.input_tokens + j.usage.output_tokens };
    return { type: 'json', usage, data: { id: j.id, object: 'chat.completion', created: Math.floor(Date.now() / 1000), model,
      choices: [{ index: 0, message: { role: 'assistant', content: text || null, ...(tool_calls.length ? { tool_calls } : {}) }, finish_reason: stopMap[j.stop_reason] || 'stop' }], usage } };
  }
  const usage = {}; const cid = 'chatcmpl-' + crypto.randomBytes(8).toString('hex');
  return { type: 'stream', usage, async *iter() {
    const toolIdx = new Map(); let n = 0;
    for await (const d of sse(res)) {
      let e; try { e = JSON.parse(d); } catch { continue; }
      if (e.type === 'message_start') { usage.prompt_tokens = e.message.usage.input_tokens; yield chunkOf(cid, model, { role: 'assistant', content: '' }); }
      else if (e.type === 'content_block_start' && e.content_block.type === 'tool_use') { const i = n++; toolIdx.set(e.index, i); yield chunkOf(cid, model, { tool_calls: [{ index: i, id: e.content_block.id, type: 'function', function: { name: e.content_block.name, arguments: '' } }] }); }
      else if (e.type === 'content_block_delta' && e.delta.type === 'text_delta') yield chunkOf(cid, model, { content: e.delta.text });
      else if (e.type === 'content_block_delta' && e.delta.type === 'input_json_delta') yield chunkOf(cid, model, { tool_calls: [{ index: toolIdx.get(e.index), function: { arguments: e.delta.partial_json } }] });
      else if (e.type === 'message_delta') { usage.completion_tokens = e.usage?.output_tokens || 0; usage.total_tokens = (usage.prompt_tokens || 0) + usage.completion_tokens; yield chunkOf(cid, model, {}, stopMap[e.delta.stop_reason] || 'stop'); }
    }
  } };
}

// ---------- Google Gemini ----------
function toGemini(body) {
  const sys = []; const contents = []; const names = new Map();
  for (const m of body.messages) {
    const text = typeof m.content === 'string' ? m.content : (m.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('\n');
    if (m.role === 'system') { sys.push(text); continue; }
    if (m.role === 'assistant' && m.tool_calls?.length) { for (const t of m.tool_calls) names.set(t.id, t.function.name); contents.push({ role: 'model', parts: m.tool_calls.map((t) => ({ functionCall: { name: t.function.name, args: safeJson(t.function.arguments) } })) }); continue; }
    if (m.role === 'tool') { contents.push({ role: 'user', parts: [{ functionResponse: { name: names.get(m.tool_call_id) || 'tool', response: { result: text } } }] }); continue; }
    contents.push({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text }] });
  }
  const out = { contents, generationConfig: {} };
  if (sys.length) out.systemInstruction = { parts: [{ text: sys.join('\n\n') }] };
  if (body.temperature != null) out.generationConfig.temperature = body.temperature;
  if (body.max_tokens) out.generationConfig.maxOutputTokens = body.max_tokens;
  if (body.tools?.length) out.tools = [{ functionDeclarations: body.tools.map((t) => ({ name: t.function.name, description: t.function.description || '', parameters: t.function.parameters })) }];
  return out;
}
function fromGemini(j, model) {
  const parts = j.candidates?.[0]?.content?.parts || [];
  const text = parts.filter((x) => x.text).map((x) => x.text).join('');
  const tool_calls = parts.filter((x) => x.functionCall).map((x, i) => ({ id: 'call_' + i + '_' + crypto.randomBytes(4).toString('hex'), type: 'function', function: { name: x.functionCall.name, arguments: JSON.stringify(x.functionCall.args || {}) } }));
  const um = j.usageMetadata || {};
  const usage = { prompt_tokens: um.promptTokenCount || 0, completion_tokens: um.candidatesTokenCount || 0, total_tokens: um.totalTokenCount || 0 };
  return { usage, text, tool_calls, finish: tool_calls.length ? 'tool_calls' : (j.candidates?.[0]?.finishReason === 'MAX_TOKENS' ? 'length' : 'stop') };
}
async function geminiChat(p, key, model, body, signal) {
  const base = p.base_url.replace(/\/$/, '');
  const url = body.stream ? `${base}/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse` : `${base}/models/${encodeURIComponent(model)}:generateContent`;
  const res = await fetch(url, { method: 'POST', signal, headers: { 'content-type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(toGemini(body)) });
  if (!res.ok) throw await upstreamError(res);
  const cid = 'chatcmpl-' + crypto.randomBytes(8).toString('hex');
  if (!body.stream) {
    const r = fromGemini(await res.json(), model);
    return { type: 'json', usage: r.usage, data: { id: cid, object: 'chat.completion', created: Math.floor(Date.now() / 1000), model,
      choices: [{ index: 0, message: { role: 'assistant', content: r.text || null, ...(r.tool_calls.length ? { tool_calls: r.tool_calls } : {}) }, finish_reason: r.finish }], usage: r.usage } };
  }
  const usage = {};
  return { type: 'stream', usage, async *iter() {
    let first = true;
    for await (const d of sse(res)) {
      let j; try { j = JSON.parse(d); } catch { continue; }
      const r = fromGemini(j, model); Object.assign(usage, r.usage);
      if (first) { yield chunkOf(cid, model, { role: 'assistant', content: '' }); first = false; }
      if (r.text) yield chunkOf(cid, model, { content: r.text });
      if (r.tool_calls.length) yield chunkOf(cid, model, { tool_calls: r.tool_calls.map((t, index) => ({ index, ...t })) });
      if (j.candidates?.[0]?.finishReason) yield chunkOf(cid, model, {}, r.finish);
    }
  } };
}

// ---------- AWS Bedrock Converse (SigV4) ----------
function sigv4({ method, url, body, region, service, ak, sk, session }) {
  const u = new URL(url); const t = new Date().toISOString().replace(/[:-]|\.\d{3}/g, ''); const d = t.slice(0, 8);
  const h = (x) => crypto.createHash('sha256').update(x).digest('hex');
  const hm = (k, x) => crypto.createHmac('sha256', k).update(x).digest();
  const headers = { host: u.host, 'x-amz-date': t, 'content-type': 'application/json' };
  if (session) headers['x-amz-security-token'] = session;
  const signed = Object.keys(headers).sort();
  const canon = [method, u.pathname.split('/').map((s) => encodeURIComponent(decodeURIComponent(s))).join('/'), '', signed.map((k) => `${k}:${headers[k]}\n`).join(''), signed.join(';'), h(body)].join('\n');
  const scope = `${d}/${region}/${service}/aws4_request`;
  const sts = ['AWS4-HMAC-SHA256', t, scope, h(canon)].join('\n');
  const key = hm(hm(hm(hm('AWS4' + sk, d), region), service), 'aws4_request');
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${ak}/${scope}, SignedHeaders=${signed.join(';')}, Signature=${crypto.createHmac('sha256', key).update(sts).digest('hex')}`;
  return headers;
}
async function bedrockChat(p, key, model, body, signal) {
  const [ak, sk, session] = String(key).split(':');
  const region = p.extra.region || (/bedrock-runtime\.([a-z0-9-]+)\./.exec(p.base_url)?.[1]) || 'us-east-1';
  const sys = body.messages.filter((m) => m.role === 'system').map((m) => ({ text: String(m.content) }));
  const messages = body.messages.filter((m) => m.role === 'user' || m.role === 'assistant').map((m) => ({ role: m.role, content: [{ text: typeof m.content === 'string' ? m.content : m.content.map((c) => c.text).join('\n') }] }));
  const payload = JSON.stringify({ messages, ...(sys.length ? { system: sys } : {}), inferenceConfig: { maxTokens: body.max_tokens || 2048, ...(body.temperature != null ? { temperature: body.temperature } : {}) } });
  const url = `${p.base_url.replace(/\/$/, '')}/model/${encodeURIComponent(model)}/converse`;
  const res = await fetch(url, { method: 'POST', signal, body: payload, headers: sigv4({ method: 'POST', url, body: payload, region, service: 'bedrock', ak, sk, session }) });
  if (!res.ok) throw await upstreamError(res);
  const j = await res.json();
  const text = (j.output?.message?.content || []).map((c) => c.text || '').join('');
  const usage = { prompt_tokens: j.usage?.inputTokens || 0, completion_tokens: j.usage?.outputTokens || 0, total_tokens: j.usage?.totalTokens || 0 };
  const data = { id: 'chatcmpl-' + crypto.randomBytes(8).toString('hex'), object: 'chat.completion', created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: j.stopReason === 'max_tokens' ? 'length' : 'stop' }], usage };
  if (!body.stream) return { type: 'json', data, usage };
  // Bedrock's binary event-stream is not implemented: emit the full answer as one chunk (honest fallback).
  return { type: 'stream', usage, async *iter() { yield chunkOf(data.id, model, { role: 'assistant', content: text }); yield chunkOf(data.id, model, {}, data.choices[0].finish_reason); } };
}

export async function chat(provider, key, upstream, body, signal) {
  const p = { ...provider, extra: JSON.parse(provider.extra || '{}'), style: PRESETS[provider.kind]?.style || 'openai' };
  switch (p.style) {
    case 'anthropic': return anthropicChat(p, key, upstream, body, signal);
    case 'gemini': return geminiChat(p, key, upstream, body, signal);
    case 'bedrock': return bedrockChat(p, key, upstream, body, signal);
    default: return openaiChat(p, key, upstream, body, signal);
  }
}

export async function embeddings(provider, key, upstream, body, signal) {
  const style = PRESETS[provider.kind]?.style || 'openai';
  if (style !== 'openai' && style !== 'azure') { const e = new Error(`Embeddings are supported for OpenAI-compatible providers; ${provider.kind} is not.`); e.status = 400; throw e; }
  const res = await fetch(`${provider.base_url.replace(/\/$/, '')}/embeddings`, { method: 'POST', signal, headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) }, body: JSON.stringify({ ...body, model: upstream }) });
  if (!res.ok) throw await upstreamError(res);
  return res.json();
}
