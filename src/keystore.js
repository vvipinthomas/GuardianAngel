// Keystore with independent unlock slots (like LUKS key slots).
//
// keys.sealed.json (v2) = { kid, box: AES-256-GCM(rootKey, privateKeys), slots: [...] }
// The 32-byte root key is never stored in plain form. Each slot is one independent way to recover it:
//
//   auto        random key file in GA_KEYRING_DIR (a separate volume — never the data volume)
//   env         scrypt(GA_MASTER_SECRET)             — Cloudflare / Kubernetes / existing installs
//   recovery    scrypt(one-time recovery code)       — kept offline by an admin, for disaster recovery
//   passphrase  scrypt(admin passphrase)             — unlocked in the browser after a restart
//   azure-kv | aws-kms | gcp-kms                     — wrapped by a non-exportable cloud KMS key
//
// At start-up GuardianAngel tries the slots it can use unattended (env, auto, cloud KMS). If none
// works it starts LOCKED: nothing but the unlock screen is served until an admin enters a
// passphrase or recovery code. A copied data volume alone can never be opened.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { kek, aesSeal, aesOpen, generateKeyMaterial, installKeys } from './crypto.js';
import { kmsWrap, kmsUnwrap, KMS_TYPES } from './kms.js';

const b64 = (b) => Buffer.from(b).toString('base64');
const FILE = 'keys.sealed.json';
let ST = { dataDir: null, keyringDir: null, masterSecret: null, rk: null, store: null, unlockedBy: null, attempts: [] };

const bad = (m, status = 400) => Object.assign(new Error(m), { status });
const aad = (store, slotId) => Buffer.from(`${store.kid}|${slotId}`);
const ctxOf = (store) => ({ app: 'guardianangel', kid: store.kid });
const keyFile = (store) => path.join(ST.keyringDir, `${store.kid}.key`);
const save = () => { const f = path.join(ST.dataDir, FILE); fs.writeFileSync(f + '.tmp', JSON.stringify(ST.store, null, 1), { mode: 0o600 }); fs.renameSync(f + '.tmp', f); };
const newSlotId = () => 's_' + crypto.randomBytes(4).toString('hex');
const sameDir = (a, b) => path.resolve(a).toLowerCase() === path.resolve(b).toLowerCase();

function secretSlot(type, secret, extra = {}) {
  const id = newSlotId(), salt = crypto.randomBytes(16);
  return { id, type, created: Date.now(), ...extra, salt: b64(salt), box: aesSeal(kek(secret, salt), ST.rk, aad(ST.store, id)) };
}
function openSecretSlot(slot, secret) {
  try { return aesOpen(kek(secret, Buffer.from(slot.salt, 'base64')), slot.box, aad(ST.store, slot.id)); } catch { return null; }
}
function finishUnlock(rk, by) {
  const json = aesOpen(rk, ST.store.box, Buffer.from(ST.store.kid)).toString('utf8'); // throws if the root key is wrong
  installKeys(ST.store.kid, json);
  ST.rk = rk; ST.unlockedBy = by;
  const s = ST.store.slots.find((x) => x.id === by.id); if (s) { s.lastUsed = Date.now(); save(); }
  return true;
}

/** Normalise a recovery code: ignore spaces, dashes and case. */
const normCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
function newRecoveryCode() {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; const b = crypto.randomBytes(30); let s = '';
  for (const x of b) s += A[x & 31];
  return s.match(/.{5}/g).join('-'); // 30 chars × 5 bits = 150 bits
}

/**
 * Open (or create) the keystore. Returns { unlocked, created, migrated, recoveryCode? }.
 * Never throws for "cannot unlock" — the server then starts locked.
 */
export async function initVault({ dataDir, keyringDir, masterSecret }) {
  ST = { dataDir, keyringDir, masterSecret: masterSecret && masterSecret.length >= 24 ? masterSecret : null, rk: null, store: null, unlockedBy: null, attempts: [] };
  if (masterSecret && masterSecret.length < 24) throw new Error('GA_MASTER_SECRET is set but shorter than 24 characters.');
  fs.mkdirSync(dataDir, { recursive: true });
  const f = path.join(dataDir, FILE);

  if (!fs.existsSync(f)) {
    const km = generateKeyMaterial();
    ST.rk = crypto.randomBytes(32);
    ST.store = { v: 2, kid: km.kid, created: Date.now(), box: aesSeal(ST.rk, Buffer.from(km.json), Buffer.from(km.kid)), slots: [] };
    if (ST.masterSecret) ST.store.slots.push(secretSlot('env', ST.masterSecret));
    else addAutoSlotUnsafe();
    save(); installKeys(km.kid, km.json); ST.unlockedBy = ST.store.slots[0];
    return { unlocked: true, created: true };
  }

  const raw = JSON.parse(fs.readFileSync(f, 'utf8'));
  if (raw.v !== 2) { // v1: private keys sealed directly with scrypt(GA_MASTER_SECRET) → migrate to slots
    if (!ST.masterSecret) throw new Error('This data directory was created with GA_MASTER_SECRET. Start once with it set; GuardianAngel then migrates to key slots and you can add an auto, passphrase or cloud KMS slot.');
    let json;
    try { json = aesOpen(kek(ST.masterSecret, Buffer.from(raw.salt, 'base64')), raw.box, Buffer.from(raw.kid)).toString('utf8'); }
    catch { throw new Error('Could not unseal keys: GA_MASTER_SECRET is wrong or the key file was tampered with.'); }
    fs.copyFileSync(f, f + '.v1.bak');
    ST.rk = crypto.randomBytes(32);
    ST.store = { v: 2, kid: raw.kid, created: Date.now(), box: aesSeal(ST.rk, Buffer.from(json), Buffer.from(raw.kid)), slots: [] };
    ST.store.slots.push(secretSlot('env', ST.masterSecret));
    save(); installKeys(raw.kid, json); ST.unlockedBy = ST.store.slots[0];
    return { unlocked: true, migrated: true };
  }

  ST.store = raw;
  for (const slot of raw.slots) {
    try {
      if (slot.type === 'env' && ST.masterSecret) { const rk = openSecretSlot(slot, ST.masterSecret); if (rk && finishUnlock(rk, slot)) return { unlocked: true }; }
      if (slot.type === 'auto' && fs.existsSync(keyFile(raw))) {
        const k = Buffer.from(fs.readFileSync(keyFile(raw), 'utf8').trim(), 'base64');
        const rk = aesOpen(k, slot.box, aad(raw, slot.id)); if (finishUnlock(rk, slot)) return { unlocked: true };
      }
      if (KMS_TYPES.includes(slot.type)) { const rk = await kmsUnwrap(slot, ctxOf(raw)); if (finishUnlock(rk, slot)) return { unlocked: true }; }
    } catch (e) { ST.attempts.push({ slot: slot.type, error: e.message.slice(0, 200) }); }
  }
  return { unlocked: false, attempts: ST.attempts };
}

export const isUnlocked = () => !!ST.rk;
const failures = [];
/** Unlock a locked server with a passphrase or recovery code (tries every such slot). */
export function unlock(secret) {
  if (ST.rk) return { unlocked: true, by: ST.unlockedBy?.type };
  const recent = failures.filter((t) => t > Date.now() - 600000);
  if (recent.length >= 10) throw bad('Too many wrong attempts. Wait 10 minutes.', 429);
  const s = String(secret || '');
  for (const slot of ST.store.slots) {
    let rk = null;
    if (slot.type === 'passphrase') rk = openSecretSlot(slot, s);
    else if (slot.type === 'recovery') rk = openSecretSlot(slot, normCode(s));
    else if (slot.type === 'env') rk = openSecretSlot(slot, s); // an operator may also type the old master secret
    if (rk) { finishUnlock(rk, slot); return { unlocked: true, by: slot.type }; }
  }
  failures.push(Date.now()); failures.splice(0, failures.length - 50);
  throw bad('That passphrase or recovery code does not unlock this server.', 401);
}

// ---------------- slot management (requires unlocked) ----------------
const needOpen = () => { if (!ST.rk) throw bad('Keystore is locked', 503); };
function addAutoSlotUnsafe() {
  fs.mkdirSync(ST.keyringDir, { recursive: true, mode: 0o700 });
  const k = crypto.randomBytes(32), id = newSlotId();
  fs.writeFileSync(keyFile(ST.store), b64(k) + '\n', { mode: 0o600 });
  ST.store.slots = ST.store.slots.filter((s) => s.type !== 'auto');
  ST.store.slots.push({ id, type: 'auto', created: Date.now(), box: aesSeal(k, ST.rk, aad(ST.store, id)) });
}

export function status() {
  if (!ST.store) return { unlocked: false, slots: [] };
  return {
    unlocked: !!ST.rk, kid: ST.store.kid, unlockedBy: ST.unlockedBy?.type || null,
    keyringDir: ST.keyringDir, autoBesideData: sameDir(ST.keyringDir, ST.dataDir), envSecretPresent: !!ST.masterSecret,
    slots: ST.store.slots.map((s) => ({ id: s.id, type: s.type, label: s.label || '', created: s.created, lastUsed: s.lastUsed || null,
      ref: s.keyId || s.name || (s.type === 'auto' ? keyFile(ST.store) : '') })),
    lockedReasons: ST.rk ? [] : ST.attempts,
    unattended: ST.store.slots.some((s) => ['auto', 'env', ...KMS_TYPES].includes(s.type)),
  };
}

export async function addSlot(body) {
  needOpen();
  const type = String(body.type || '');
  let slot;
  if (type === 'auto') { addAutoSlotUnsafe(); save(); return { id: ST.store.slots.at(-1).id }; }
  if (type === 'env') {
    if (!ST.masterSecret) throw bad('GA_MASTER_SECRET is not set in this process, so there is nothing to bind');
    ST.store.slots = ST.store.slots.filter((s) => s.type !== 'env');
    slot = secretSlot('env', ST.masterSecret);
  } else if (type === 'passphrase') {
    const p = String(body.passphrase || '');
    if (p.length < 16) throw bad('Use a passphrase of at least 16 characters (several random words work well)');
    slot = secretSlot('passphrase', p, { label: String(body.label || 'passphrase').slice(0, 60) });
  } else if (type === 'recovery') {
    const code = newRecoveryCode();
    ST.store.slots = ST.store.slots.filter((s) => s.type !== 'recovery'); // a new kit retires the old one
    slot = secretSlot('recovery', normCode(code));
    ST.store.slots.push(slot); save();
    return { id: slot.id, recoveryCode: code, kid: ST.store.kid };
  } else if (KMS_TYPES.includes(type)) {
    const id = newSlotId();
    const w = await kmsWrap(type, body, ST.rk, ctxOf(ST.store));
    const back = await kmsUnwrap({ type, ...w }, ctxOf(ST.store)); // prove the round trip before trusting it
    if (!crypto.timingSafeEqual(back, ST.rk)) throw bad('The KMS key wrapped but did not unwrap to the same value', 502);
    slot = { id, type, created: Date.now(), label: String(body.label || '').slice(0, 60), ...w };
  } else throw bad('Unknown slot type');
  ST.store.slots.push(slot); save();
  return { id: slot.id };
}

export function removeSlot(id) {
  needOpen();
  const s = ST.store.slots.find((x) => x.id === id); if (!s) throw bad('Slot not found', 404);
  if (ST.store.slots.length <= 1) throw bad('This is the last way to unlock the keys — add another slot first');
  ST.store.slots = ST.store.slots.filter((x) => x.id !== id);
  if (s.type === 'auto') fs.rmSync(keyFile(ST.store), { force: true });
  // Retiring the master secret must also retire the pre-migration copy it can still open.
  if (s.type === 'env') fs.rmSync(path.join(ST.dataDir, FILE + '.v1.bak'), { force: true });
  save();
  return { removed: s.type };
}

/** Raw keystore file contents (for backups — it only contains wrapped material). */
export const storeJson = () => JSON.stringify(ST.store);
