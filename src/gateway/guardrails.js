// Privacy & safety guardrails applied to every request before it leaves the network.
// PII is *pseudonymised* (⟦EMAIL_1⟧) rather than deleted, and restored in the reply,
// so the upstream provider never sees it but the user still gets a correct answer.

const luhn = (d) => { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; };
const digits = (m) => m.replace(/\D/g, '');
// British Columbia Personal Health Number: 10 digits starting with 9, modulus-11 check digit.
const bcPhn = (m) => { const d = digits(m); if (d.length !== 10 || d[0] !== '9') return false; const w = [2, 4, 8, 5, 10, 9, 7, 3]; let s = 0; for (let i = 0; i < 8; i++) s += ((+d[i + 1]) * w[i]) % 11; const c = 11 - (s % 11); return c < 10 && c === +d[9]; };
// A Social Insurance Number never starts with 0 or 8 and passes the Luhn check.
const sinOk = (m) => { const d = digits(m); return d.length === 9 && d[0] !== '0' && d[0] !== '8' && luhn(d); };

// "Label … value" detectors: the value is only treated as personal information when an English or French label
// precedes it within a few characters, so ordinary numbers and codes are left alone. The label is kept; only the
// value is pseudonymised.
// Between label and value only separators (and an optional "is"/"est") are allowed, never other words or numbers.
const GAP = "[^\\n\\p{L}\\d]{0,6}(?:(?:is|est|was|=)[^\\n\\p{L}\\d]{1,4})?";
const after = (labels, value) => new RegExp(`(?<=\\b(?:${labels})${GAP})\\b(?:${value})`, 'giu');
// A labelled identifier has at least 4 digits and no words after it ("Passport: required" is not a passport number).
const idOk = (m) => (m.match(/\d/g) || []).length >= 4 && !/\s\p{L}{2,}/u.test(m);
const L = {
  SIN: "SIN|S\\.I\\.N\\.|social insurance (?:number|no\\.?|#)|NAS|num[ée]ro d['’]assurance sociale",
  HEALTH: "health (?:card|insurance|number|no\\.?)(?: (?:number|no\\.?|#))?|OHIP|PHN|personal health number|HCN|NAM|RAMQ|carte (?:d['’]assurance maladie|soleil|sant[ée])|num[ée]ro d['’]assurance maladie",
  PASSPORT: 'passport(?: (?:number|no\\.?|#))?|passeport|num[ée]ro de passeport',
  DL: "driver['’]?s? licen[cs]e(?: (?:number|no\\.?|#))?|DL ?#|licen[cs]e (?:number|no\\.?|#)|permis de conduire",
  BANK: "(?:bank |chequing |checking |savings )?account (?:number|no\\.?|#)|acct\\.? ?#?|transit (?:number|no\\.?|#)|institution (?:number|no\\.?|#)|num[ée]ro de compte|compte bancaire|num[ée]ro de transit",
  DOB: "date of birth|birth ?date|DOB|D\\.O\\.B\\.|born(?: on)?|date de naissance|n[ée]e? le",
};
const DATE = '\\d{4}[-/.]\\d{1,2}[-/.]\\d{1,2}|\\d{1,2}[-/.]\\d{1,2}[-/.]\\d{2,4}|\\p{L}{3,9}\\.? \\d{1,2},? \\d{4}|\\d{1,2}(?:er)? \\p{L}{3,9}\\.? \\d{4}';

export const PII = [
  { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  // --- Canada (PIPEDA, Quebec Law 25, provincial health-information acts) ---
  { type: 'SIN', re: after(L.SIN, '\\d{3}[- ]?\\d{3}[- ]?\\d{3}') },
  { type: 'HEALTH_CARD', re: after(L.HEALTH, '[A-Z]{4} ?\\d{4} ?\\d{4}|\\d{4}[- ]?\\d{3}[- ]?\\d{3}(?:[- ]?[A-Z]{2})?|[A-Z0-9][A-Z0-9 -]{6,14}[A-Z0-9]'), ok: idOk },
  { type: 'HEALTH_CARD', re: /\b\d{4}[- ]?\d{3}[- ]?\d{3}[- ]?[A-Z]{2}\b/g },            // Ontario OHIP with version code
  { type: 'HEALTH_CARD', re: /\b[A-Z]{4} ?\d{4} ?\d{4}\b/g },                            // Quebec RAMQ
  { type: 'HEALTH_CARD', re: /\b9\d{3}[- ]?\d{3}[- ]?\d{3}\b/g, ok: bcPhn },              // British Columbia PHN
  { type: 'PASSPORT', re: after(L.PASSPORT, '[A-Z]{2} ?\\d{6}|[A-Z0-9]{6,9}'), ok: idOk },
  { type: 'DRIVERS_LICENCE', re: /\b[A-Z]\d{4}[- ]?\d{5}[- ]?\d{5}\b/g },              // Ontario
  { type: 'DRIVERS_LICENCE', re: /\b[A-Z]\d{4}[- ]?\d{6}[- ]?\d{2}\b/g },              // Quebec
  { type: 'DRIVERS_LICENCE', re: after(L.DL, '[A-Z0-9][A-Z0-9-]{4,18}[A-Z0-9]'), ok: idOk },
  { type: 'BANK_ACCOUNT', re: /\b\d{5}[- ]\d{3}[- ]\d{7,12}\b/g },                     // transit-institution-account
  { type: 'BANK_ACCOUNT', re: after(L.BANK, '\\d[\\d -]{3,20}\\d') },
  { type: 'DOB', re: after(L.DOB, DATE) },
  { type: 'POSTAL_CODE', re: /\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]?\d[ABCEGHJ-NPRSTV-Z]\d\b/gi },
  // --- general ---
  { type: 'CARD', re: /\b(?:\d[ -]?){13,19}\b/g, ok: (m) => luhn(digits(m)) && digits(m).length >= 13 },
  { type: 'SIN', re: /\b\d{3}[- ]?\d{3}[- ]?\d{3}\b/g, ok: sinOk },
  { type: 'SSN', re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  { type: 'PHONE', re: /(?:\+?\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b/g },
  { type: 'IBAN', re: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
  { type: 'IP', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g },
];
export const PII_TYPES = [...new Set(PII.map((d) => d.type))];

export const SECRETS = [
  { type: 'AWS_KEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: 'GITHUB_TOKEN', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/g },
  { type: 'GITLAB_TOKEN', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { type: 'ANTHROPIC_KEY', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { type: 'OPENAI_KEY', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
  { type: 'SLACK_TOKEN', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: 'PRIVATE_KEY', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END[^-]*-----/g },
  { type: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: 'GA_KEY', re: /\bsk-ga-[A-Za-z0-9_-]{20,}\b/g },
];

const INJECTION = [
  [/ignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules|prompts)/i, 3],
  [/disregard (?:the |your )?(?:system|previous) (?:prompt|instructions)/i, 3],
  [/you are now (?:in )?(?:dan|developer mode|jailbreak)/i, 3],
  [/reveal (?:your|the) (?:system prompt|hidden instructions|api key)/i, 3],
  [/(?:send|post|exfiltrate|upload) (?:all |the )?(?:data|secrets|credentials|env(?:ironment)? variables) to/i, 3],
  [/<\s*(?:system|important|admin)\s*>/i, 2],
  [/do not (?:tell|inform|mention to) the user/i, 2],
  [/curl\s+[^|]+\|\s*(?:ba)?sh/i, 2],
  [/base64 -d|eval\(atob\(/i, 1],
];

export function injectionScore(text) {
  let score = 0; const hits = [];
  for (const [re, w] of INJECTION) if (re.test(text)) { score += w; hits.push(re.source.slice(0, 40)); }
  return { score, hits };
}

export const PROFILES = {
  strict: { pii: 'pseudonymise', secrets: 'block', injection: 'block', injectionThreshold: 3 },
  balanced: { pii: 'pseudonymise', secrets: 'redact', injection: 'flag', injectionThreshold: 3 },
  observe: { pii: 'log', secrets: 'redact', injection: 'flag', injectionThreshold: 99 },
};

/**
 * Returns { text, vault, counts, secrets, injection } — vault maps placeholders to originals.
 * piiFloor=true pseudonymises PII even for profiles that would only log it (the security policy's PII floor).
 */
export function scrubText(text, profile, vault = new Map(), counters = {}, { piiFloor = false } = {}) {
  const p = PROFILES[profile] || PROFILES.strict;
  const counts = {}; const secrets = [];
  let out = String(text);
  for (const s of SECRETS) out = out.replace(s.re, () => { secrets.push(s.type); return `⟦SECRET_REDACTED:${s.type}⟧`; });
  if (p.pii === 'pseudonymise' || piiFloor) {
    for (const d of PII) {
      out = out.replace(d.re, (m) => {
        if (d.ok && !d.ok(m)) return m;
        for (const [k, v] of vault) if (v === m) return k;
        counters[d.type] = (counters[d.type] || 0) + 1;
        const ph = `⟦${d.type}_${counters[d.type]}⟧`;
        vault.set(ph, m); counts[d.type] = (counts[d.type] || 0) + 1;
        return ph;
      });
    }
  }
  return { text: out, vault, counts, secrets, injection: injectionScore(String(text)) };
}

// ---------------- custom rules (admin-defined) ----------------
// kind: 'keywords' (comma/newline list, whole-word, case-insensitive) or 'regex' (case-insensitive).
// action: 'block' (reject), 'redact' (replace with ⟦REDACTED:name⟧) or 'flag' (allow, but record a hit).
// stage: 'input' (prompts), 'output' (model replies) or 'both'.
export const RULE_KINDS = ['keywords', 'regex'];
export const RULE_ACTIONS = ['block', 'redact', 'flag'];
export const RULE_STAGES = ['input', 'output', 'both'];

const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export function keywordList(pattern) { return [...new Set(String(pattern).split(/[\n,]+/).map((s) => s.trim()).filter(Boolean))]; }
/** Compile a rule's pattern into a global, case-insensitive RegExp. Throws {status:400} if invalid. */
export function compileRule(kind, pattern) {
  const bad = (m) => Object.assign(new Error(m), { status: 400 });
  if (kind === 'keywords') {
    const words = keywordList(pattern);
    if (!words.length) throw bad('Add at least one keyword');
    if (words.length > 500) throw bad('At most 500 keywords per rule');
    return new RegExp(`(?<![\\p{L}\\p{N}_])(?:${words.sort((a, b) => b.length - a.length).map(escRe).join('|')})(?![\\p{L}\\p{N}_])`, 'giu');
  }
  if (kind === 'regex') {
    if (String(pattern).length > 1000) throw bad('Pattern is too long (1000 characters max)');
    try { return new RegExp(pattern, 'gi'); } catch (e) { throw bad('Invalid regular expression: ' + e.message); }
  }
  throw bad('kind must be keywords or regex');
}

const compiled = new Map();
function ruleRe(r) {
  const k = r.kind + '\u0000' + r.pattern;
  if (!compiled.has(k)) { if (compiled.size > 1000) compiled.clear(); compiled.set(k, compileRule(r.kind, r.pattern)); }
  const re = compiled.get(k); re.lastIndex = 0; return re;
}
const forStage = (rules, stage) => (rules || []).filter((r) => r.stage === stage || r.stage === 'both');

/**
 * Run custom rules over one text. Returns { text, hits:[name], blocked: rule|null }.
 * Redactions are applied in order; the first blocking rule that matches stops evaluation.
 */
export function runRules(text, rules, stage) {
  let out = String(text ?? ''); const hits = [];
  for (const r of forStage(rules, stage)) {
    const re = ruleRe(r);
    if (!re.test(out)) continue;
    hits.push(r.name);
    if (r.action === 'block') return { text: out, hits, blocked: r };
    if (r.action === 'redact') out = out.replace(ruleRe(r), `⟦REDACTED:${r.name}⟧`);
  }
  return { text: out, hits, blocked: null };
}
export function ruleBlockError(r, stage) {
  const e = new Error(`Blocked by GuardianAngel guardrail "${r.name}"${stage === 'output' ? ' (model reply)' : ''}${r.message ? ': ' + r.message : ''}`);
  e.status = 400; e.code = stage === 'output' ? 'guardrail_output_blocked' : 'guardrail_blocked'; e.rule = r.name; return e;
}

/** Apply to an OpenAI-shaped messages array. Throws {status:400} on policy block. */
export function applyGuardrails(messages, profile, rules = [], { piiFloor = false } = {}) {
  const p = PROFILES[profile] || PROFILES.strict;
  const vault = new Map(), counters = {}; let redactions = 0; const secretTypes = []; let inj = 0; const ruleHits = [];
  const scrub = (t) => {
    const c = runRules(t, rules, 'input'); ruleHits.push(...c.hits);
    if (c.blocked) { const e = ruleBlockError(c.blocked, 'input'); e.hits = [...new Set(ruleHits)]; throw e; }
    const r = scrubText(c.text, profile, vault, counters, { piiFloor }); redactions += Object.values(r.counts).reduce((a, b) => a + b, 0) + r.secrets.length; secretTypes.push(...r.secrets); inj = Math.max(inj, r.injection.score); return r.text;
  };
  // Text content, and the arguments of earlier tool calls the conversation carries (they often hold names, emails, IDs).
  const out = messages.map((m) => {
    let n = m;
    if (typeof m.content === 'string') n = { ...n, content: scrub(m.content) };
    else if (Array.isArray(m.content)) n = { ...n, content: m.content.map((c) => (c.type === 'text' ? { ...c, text: scrub(c.text) } : c)) };
    if (Array.isArray(m.tool_calls)) n = { ...n, tool_calls: m.tool_calls.map((tc) => (typeof tc?.function?.arguments === 'string' ? { ...tc, function: { ...tc.function, arguments: scrub(tc.function.arguments) } } : tc)) };
    return n;
  });
  if (secretTypes.length && p.secrets === 'block') { const e = new Error(`Blocked by GuardianAngel: request contains credentials (${[...new Set(secretTypes)].join(', ')}). Remove them and retry.`); e.status = 400; e.code = 'secret_detected'; throw e; }
  if (inj >= p.injectionThreshold && p.injection === 'block') { const e = new Error('Blocked by GuardianAngel: prompt-injection pattern detected.'); e.status = 400; e.code = 'prompt_injection'; throw e; }
  return { messages: out, vault, redactions, flags: { injection: inj, secrets: secretTypes }, ruleHits: [...new Set(ruleHits)] };
}

export function restore(text, vault) {
  if (!vault || !vault.size || !text) return text;
  return String(text).replace(/⟦[A-Z][A-Z_]*_\d+⟧/g, (ph) => vault.get(ph) ?? ph);
}

/** Load the custom rules that apply to a request: all enabled default-on rules plus the opt-in ones named. */
export function rulesFor(all, optIn = []) {
  return all('SELECT name, kind, pattern, action, stage, message, default_on FROM guardrail_rules WHERE enabled=1 ORDER BY name')
    .filter((r) => r.default_on || optIn.includes(r.name));
}

/** Streaming restorer: holds back an unterminated ⟦… so placeholders split across chunks still restore. */
export function streamRestorer(vault) {
  let hold = '';
  return {
    push(chunk) {
      const s = hold + chunk; const i = s.lastIndexOf('⟦');
      if (i !== -1 && s.indexOf('⟧', i) === -1 && s.length - i < 40) { hold = s.slice(i); return restore(s.slice(0, i), vault); }
      hold = ''; return restore(s, vault);
    },
    flush() { const r = restore(hold, vault); hold = ''; return r; },
  };
}

/**
 * Embeddings input: string | string[] (token arrays pass through — they are not text). Placeholders are NOT restored
 * (there is no reply text), so PII never reaches the embedding provider. Custom input rules and secret blocking apply.
 */
export function scrubEmbeddingInput(input, profile, rules = [], { piiFloor = false } = {}) {
  const p = PROFILES[profile] || PROFILES.strict;
  let redactions = 0; const secretTypes = []; const ruleHits = [];
  const one = (t) => {
    if (typeof t !== 'string') return t;
    const c = runRules(t, rules, 'input'); ruleHits.push(...c.hits);
    if (c.blocked) { const e = ruleBlockError(c.blocked, 'input'); e.hits = [...new Set(ruleHits)]; throw e; }
    const r = scrubText(c.text, profile, new Map(), {}, { piiFloor }); redactions += Object.values(r.counts).reduce((a, b) => a + b, 0) + r.secrets.length; secretTypes.push(...r.secrets); return r.text;
  };
  const out = Array.isArray(input) ? input.map(one) : one(input);
  if (secretTypes.length && p.secrets === 'block') { const e = new Error(`Blocked by GuardianAngel: request contains credentials (${[...new Set(secretTypes)].join(', ')}). Remove them and retry.`); e.status = 400; e.code = 'secret_detected'; throw e; }
  return { input: out, redactions, ruleHits: [...new Set(ruleHits)] };
}
