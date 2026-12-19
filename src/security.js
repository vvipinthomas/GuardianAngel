// Security policy: account, session, key and gateway-access rules an admin can tighten in the console.
// Values are clamped so the policy can only be made stricter than safe floors (e.g. passwords never < 12).
import net from 'node:net';
import { setting, setSetting } from './db.js';

export const SECURITY_DEFAULTS = {
  passwordMinLength: 12,   // 12–128
  sessionHours: 8,         // 1–24
  lockoutAttempts: 5,      // failed sign-ins before a lock, 3–20
  lockoutMinutes: 15,      // 1–1440
  mfaForAll: false,        // require TOTP for every role, not only admins
  maxKeyDays: 0,           // 0 = keys may never expire; otherwise every new key expires within N days
  devKeyBudgetCap: 50,     // highest budget (USD) a developer may give their own key
  gatewayIpAllowlist: [],  // CIDRs/IPs allowed to call /v1 and /mcp; empty = any
  maxPromptChars: 0,       // 0 = no limit; otherwise reject prompts longer than this
  // Privacy (PIPEDA principle 4.5 / Quebec Law 25: limit use, disclosure and retention of personal information)
  piiAlwaysProtect: true,  // PII is pseudonymised for EVERY key, even ones on the "observe" profile
  retentionDays: 365,      // gateway usage records, agent runs, job logs and expired tokens older than this are deleted; 0 = keep
};

const clampInt = (v, lo, hi, d) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };

export function security() { return { ...SECURITY_DEFAULTS, ...(setting('security') || {}) }; }

function parseCidr(s) {
  const [addr, bits] = String(s).trim().split('/');
  const type = net.isIP(addr) === 4 ? 'ipv4' : net.isIP(addr) === 6 ? 'ipv6' : null;
  if (!type) return null;
  const max = type === 'ipv4' ? 32 : 128;
  const prefix = bits === undefined ? max : Number(bits);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  return { addr, prefix, type };
}

/** Validates and normalises an update; throws {status:400} with a readable message on bad input. */
export function updateSecurity(input) {
  const cur = security();
  const v = { ...cur };
  const bad = (m) => Object.assign(new Error(m), { status: 400 });
  if (input.passwordMinLength !== undefined) v.passwordMinLength = clampInt(input.passwordMinLength, 12, 128, cur.passwordMinLength);
  if (input.sessionHours !== undefined) v.sessionHours = clampInt(input.sessionHours, 1, 24, cur.sessionHours);
  if (input.lockoutAttempts !== undefined) v.lockoutAttempts = clampInt(input.lockoutAttempts, 3, 20, cur.lockoutAttempts);
  if (input.lockoutMinutes !== undefined) v.lockoutMinutes = clampInt(input.lockoutMinutes, 1, 1440, cur.lockoutMinutes);
  if (input.mfaForAll !== undefined) v.mfaForAll = !!input.mfaForAll;
  if (input.maxKeyDays !== undefined) v.maxKeyDays = clampInt(input.maxKeyDays, 0, 3650, cur.maxKeyDays);
  if (input.devKeyBudgetCap !== undefined) v.devKeyBudgetCap = Math.max(0, Number(input.devKeyBudgetCap) || 0);
  if (input.piiAlwaysProtect !== undefined) v.piiAlwaysProtect = !!input.piiAlwaysProtect;
  if (input.retentionDays !== undefined) { const d = Math.round(Number(input.retentionDays)); v.retentionDays = d === 0 ? 0 : clampInt(d, 30, 3650, cur.retentionDays); }
  if (input.maxPromptChars !== undefined) v.maxPromptChars = clampInt(input.maxPromptChars, 0, 10_000_000, cur.maxPromptChars);
  if (input.gatewayIpAllowlist !== undefined) {
    const list = (Array.isArray(input.gatewayIpAllowlist) ? input.gatewayIpAllowlist : String(input.gatewayIpAllowlist).split(/[\s,]+/)).map((s) => String(s).trim()).filter(Boolean);
    const badOnes = list.filter((s) => !parseCidr(s));
    if (badOnes.length) throw bad(`Not an IP address or CIDR range: ${badOnes.join(', ')}`);
    v.gatewayIpAllowlist = list;
  }
  setSetting('security', v);
  return v;
}

let cached = { key: null, list: null };
/** True when the caller's IP may use the AI/MCP gateway under the current allowlist. */
export function gatewayIpAllowed(ip) {
  const allow = security().gatewayIpAllowlist;
  if (!allow.length) return true;
  const key = allow.join(',');
  if (cached.key !== key) {
    const bl = new net.BlockList();
    for (const c of allow.map(parseCidr).filter(Boolean)) bl.addSubnet(c.addr, c.prefix, c.type);
    cached = { key, list: bl };
  }
  const a = String(ip || '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '');
  const type = net.isIP(a) === 4 ? 'ipv4' : net.isIP(a) === 6 ? 'ipv6' : null;
  return !!type && cached.list.check(a, type);
}
