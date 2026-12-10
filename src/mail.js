// Outgoing email through your own SMTP server (no third-party service, no dependencies).
// Supports implicit TLS (465), STARTTLS (587) and plain relays (25, internal only), AUTH PLAIN/LOGIN.
// The SMTP password is sealed at rest like every other secret.
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { setting, setSetting, all, audit } from './db.js';
import { seal, open } from './crypto.js';

export const SMTP_MODES = ['starttls', 'tls', 'none'];

export function smtpConfig() { return setting('smtp') || null; }
export const smtpReady = () => { const c = smtpConfig(); return !!(c?.host && c?.from); };
/** Settings safe to show in the console (password replaced by a flag). */
export function smtpPublic() { const c = smtpConfig(); if (!c) return { configured: false }; const { pass_sealed, ...rest } = c; return { ...rest, has_password: !!pass_sealed, configured: smtpReady() }; }

const bad = (m) => Object.assign(new Error(m), { status: 400 });
const clean = (s) => String(s ?? '').replace(/[\r\n]+/g, ' ').trim();
const addrOk = (a) => /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(a);

export function updateSmtp(body) {
  const cur = smtpConfig() || {};
  if (body.clear) { setSetting('smtp', null); return { configured: false }; }
  const host = clean(body.host ?? cur.host);
  const port = Math.round(+(body.port ?? cur.port ?? 587));
  const mode = body.mode ?? cur.mode ?? 'starttls';
  const from = clean(body.from ?? cur.from);
  if (!host || !/^[\w.-]+$/.test(host)) throw bad('SMTP host is required (a hostname or IP)');
  if (!(port > 0 && port < 65536)) throw bad('SMTP port must be 1–65535');
  if (!SMTP_MODES.includes(mode)) throw bad('Security must be starttls, tls or none');
  const fromAddr = /<([^>]+)>/.exec(from)?.[1] || from;
  if (!addrOk(fromAddr)) throw bad('From must be an email address, e.g. "GuardianAngel <noreply@example.com>"');
  const v = { host, port, mode, from, user: clean(body.user ?? cur.user ?? ''), pass_sealed: cur.pass_sealed || null };
  if (body.pass) v.pass_sealed = seal(String(body.pass), 'smtp');
  if (body.pass === '' && body.clearPassword) v.pass_sealed = null;
  setSetting('smtp', v);
  return smtpPublic();
}

function client(sock) {
  let buf = '', waiter = null;
  const onData = (d) => { buf += d.toString('utf8'); pump(); };
  function pump() {
    if (!waiter) return;
    const lines = buf.split('\r\n');
    for (let i = 0; i < lines.length - 1; i++) {
      if (/^\d{3} /.test(lines[i])) { const text = lines.slice(0, i + 1).join('\n'); buf = lines.slice(i + 1).join('\r\n'); const w = waiter; waiter = null; w.resolve({ code: +lines[i].slice(0, 3), text }); return; }
    }
  }
  const onFail = (e) => { if (waiter) { const w = waiter; waiter = null; w.reject(e instanceof Error ? e : new Error('SMTP connection closed')); } };
  sock.on('data', onData); sock.on('error', onFail); sock.on('close', onFail);
  return {
    read() { return new Promise((resolve, reject) => { waiter = { resolve, reject }; pump(); }); },
    async cmd(line, ok) { sock.write(line + '\r\n'); const r = await this.read(); if (ok && !ok.includes(r.code)) throw new Error(`SMTP ${line.split(' ')[0]} failed: ${r.text.slice(0, 200)}`); return r; },
    detach() { sock.off('data', onData); sock.off('error', onFail); sock.off('close', onFail); },
  };
}

/** Send one plain-text email. Throws on failure (callers decide whether that is fatal). */
export async function sendMail({ to, subject, text }) {
  const c = smtpConfig(); if (!smtpReady()) throw new Error('Email is not configured');
  const rcpt = clean(to); if (!addrOk(rcpt)) throw new Error('Invalid recipient');
  const fromAddr = /<([^>]+)>/.exec(c.from)?.[1] || c.from;
  const timeout = 20000;
  const connect = () => new Promise((resolve, reject) => {
    const s = c.mode === 'tls' ? tls.connect({ host: c.host, port: c.port, servername: c.host }) : net.connect({ host: c.host, port: c.port });
    s.setTimeout(timeout, () => s.destroy(new Error('SMTP timeout')));
    s.once(c.mode === 'tls' ? 'secureConnect' : 'connect', () => resolve(s)); s.once('error', reject);
  });
  let sock = await connect();
  try {
    let io = client(sock);
    let r = await io.read(); if (r.code !== 220) throw new Error('SMTP greeting: ' + r.text.slice(0, 200));
    let ehlo = await io.cmd('EHLO guardianangel', [250]);
    if (c.mode === 'starttls') {
      if (!/STARTTLS/i.test(ehlo.text)) throw new Error('Server does not offer STARTTLS');
      await io.cmd('STARTTLS', [220]); io.detach();
      sock = await new Promise((resolve, reject) => { const t = tls.connect({ socket: sock, servername: c.host }, () => resolve(t)); t.once('error', reject); });
      sock.setTimeout(timeout, () => sock.destroy(new Error('SMTP timeout')));
      io = client(sock); ehlo = await io.cmd('EHLO guardianangel', [250]);
    }
    if (c.user && c.pass_sealed) {
      const pass = open(c.pass_sealed, 'smtp');
      if (/AUTH[^\n]*PLAIN/i.test(ehlo.text)) await io.cmd('AUTH PLAIN ' + Buffer.from(`\0${c.user}\0${pass}`).toString('base64'), [235]);
      else { await io.cmd('AUTH LOGIN', [334]); await io.cmd(Buffer.from(c.user).toString('base64'), [334]); await io.cmd(Buffer.from(pass).toString('base64'), [235]); }
    }
    await io.cmd(`MAIL FROM:<${fromAddr}>`, [250]);
    await io.cmd(`RCPT TO:<${rcpt}>`, [250, 251]);
    await io.cmd('DATA', [354]);
    const body = Buffer.from(String(text)).toString('base64').replace(/.{76}/g, '$&\r\n');
    const msg = [`From: ${clean(c.from)}`, `To: <${rcpt}>`, `Subject: =?UTF-8?B?${Buffer.from(clean(subject)).toString('base64')}?=`, `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${crypto.randomUUID()}@${fromAddr.split('@')[1]}>`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '', body, '.'].join('\r\n');
    await io.cmd(msg, [250]);
    await io.cmd('QUIT').catch(() => {});
  } finally { sock.destroy(); }
}

/** Fire-and-forget notification: never fails the request that triggered it, but failures are audited. */
export function notify(to, subject, text) {
  if (!smtpReady()) return;
  for (const addr of [].concat(to).filter(Boolean)) sendMail({ to: addr, subject, text }).catch((e) => audit('system', 'mail.failed', addr, { subject, error: e.message.slice(0, 200) }));
}
export const approverEmails = () => all("SELECT email FROM users WHERE role IN ('admin','security') AND disabled=0 AND status='active'").map((u) => u.email);
export const adminEmails = () => all("SELECT email FROM users WHERE role='admin' AND disabled=0 AND status='active'").map((u) => u.email);
