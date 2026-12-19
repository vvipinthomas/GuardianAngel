// GuardianAngel cryptography core.
// - Secrets at rest: hybrid post-quantum envelope = ML-KEM-768 (FIPS 203) + X25519,
//   combined with HKDF-SHA-256, sealed with AES-256-GCM. Breaking it needs BOTH a
//   quantum break of ML-KEM and a classical break of X25519.
// - Integrity: ML-DSA-65 (FIPS 204) signatures over a SHA-256 hash chain (audit log,
//   policy snapshots, scan reports).
// - The long-term private keys are sealed under a random root key; src/keystore.js manages the
//   independent "slots" (auto key file, passphrase, recovery code, cloud KMS, env secret) that unwrap it.
import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';

const b64 = (u) => Buffer.from(u).toString('base64');
const ub64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const INFO = Buffer.from('GuardianAngel/v1/hybrid-envelope');

let KEYS = null; // { kem:{pk,sk}, x:{pk,sk}, dsa:{pk,sk}, kid }

export function kek(secret, salt) {
  return crypto.scryptSync(secret, salt, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

export function aesSeal(key, plain, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad) c.setAAD(aad);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return { iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()) };
}
export function aesOpen(key, box, aad) {
  const tag = Buffer.from(box.tag, 'base64');
  if (tag.length !== 16) throw new Error('Invalid authentication tag'); // reject truncated GCM tags (forgery hardening)
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'), { authTagLength: 16 });
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(Buffer.from(box.ct, 'base64')), d.final()]);
}

/** Fresh long-term key material (ML-KEM-768, X25519, ML-DSA-65) as a JSON string, plus a key ID. */
export function generateKeyMaterial() {
  const kem = ml_kem768.keygen();
  const xsk = x25519.utils.randomSecretKey();
  const dsa = ml_dsa65.keygen();
  return {
    kid: 'ga-' + crypto.randomBytes(6).toString('hex'),
    json: JSON.stringify({ kem: { pk: b64(kem.publicKey), sk: b64(kem.secretKey) }, x: { pk: b64(x25519.getPublicKey(xsk)), sk: b64(xsk) }, dsa: { pk: b64(dsa.publicKey), sk: b64(dsa.secretKey) } }),
  };
}
/** Load unsealed key material into memory (called by the keystore once a slot unlocks it). */
export function installKeys(kid, json) {
  const j = JSON.parse(json);
  KEYS = { kid, kem: { pk: ub64(j.kem.pk), sk: ub64(j.kem.sk) }, x: { pk: ub64(j.x.pk), sk: ub64(j.x.sk) }, dsa: { pk: ub64(j.dsa.pk), sk: ub64(j.dsa.sk) } };
  return KEYS;
}
export const keysLoaded = () => !!KEYS;

function need() { if (!KEYS) throw new Error('keys not loaded'); return KEYS; }

/** Seal a secret (string) to the vault's hybrid PQ public keys. Returns a compact JSON string. */
export function seal(plaintext, context = '') {
  const K = need();
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(K.kem.pk);
  const eph = x25519.utils.randomSecretKey();
  const ephPk = x25519.getPublicKey(eph);
  const xss = x25519.getSharedSecret(eph, K.x.pk);
  const salt = crypto.randomBytes(16);
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([sharedSecret, xss]), salt, INFO, 32));
  const box = aesSeal(key, Buffer.from(String(plaintext), 'utf8'), Buffer.from(context));
  return JSON.stringify({ v: 1, alg: 'ML-KEM-768+X25519/HKDF-SHA256/AES-256-GCM', kid: K.kid, kem: b64(cipherText), epk: b64(ephPk), salt: b64(salt), ...box });
}

export function open(envelope, context = '') {
  const K = need();
  const e = JSON.parse(envelope);
  const ss = ml_kem768.decapsulate(ub64(e.kem), K.kem.sk);
  const xss = x25519.getSharedSecret(K.x.sk, ub64(e.epk));
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ss, xss]), Buffer.from(e.salt, 'base64'), INFO, 32));
  return aesOpen(key, e, Buffer.from(context)).toString('utf8');
}

export function sign(bytes) { return b64(ml_dsa65.sign(new Uint8Array(Buffer.from(bytes)), need().dsa.sk)); }
export function verify(bytes, sigB64, pkB64) {
  try { return ml_dsa65.verify(ub64(sigB64), new Uint8Array(Buffer.from(bytes)), pkB64 ? ub64(pkB64) : need().dsa.pk); }
  catch { return false; }
}
export function publicKeys() {
  const K = need();
  return { kid: K.kid, mlkem768: b64(K.kem.pk), x25519: b64(K.x.pk), mldsa65: b64(K.dsa.pk) };
}

export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const randomToken = (n = 32) => crypto.randomBytes(n).toString('base64url');
export function hashKey(token) { return crypto.createHash('sha256').update('ga-vkey:' + token).digest('hex'); }
export function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(pw, salt, 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$${salt.toString('base64')}$${h.toString('base64')}`;
}
export function checkPassword(pw, stored) {
  const [, s, h] = String(stored).split('$');
  if (!s || !h) return false;
  const calc = crypto.scryptSync(pw, Buffer.from(s, 'base64'), 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return crypto.timingSafeEqual(calc, Buffer.from(h, 'base64'));
}

// RFC 6238 TOTP (SHA-1, 30s, 6 digits) — compatible with every authenticator app.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function newTotpSecret() {
  const b = crypto.randomBytes(20); let bits = '', out = '';
  for (const x of b) bits += x.toString(2).padStart(8, '0');
  for (let i = 0; i + 5 <= bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}
function b32decode(s) {
  let bits = ''; for (const c of s.replace(/=+$/, '').toUpperCase()) { const v = B32.indexOf(c); if (v < 0) continue; bits += v.toString(2).padStart(5, '0'); }
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
export function totp(secret, t = Date.now()) {
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = crypto.createHmac('sha1', b32decode(secret)).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}
export function checkTotp(secret, code) { return totpStep(secret, code) >= 0; }
/** The 30-second time step a valid code belongs to (±1 step of clock drift), or -1. Lets callers refuse replays. */
export function totpStep(secret, code) {
  const c = String(code || '').trim(); const t = Date.now();
  for (const w of [-1, 0, 1]) if (safeEqual(totp(secret, t + w * 30000), c)) return Math.floor((t + w * 30000) / 30000);
  return -1;
}
