#!/usr/bin/env node
// Headless key-slot management. Run it while GuardianAngel is STOPPED (it edits the keystore file).
//
//   node scripts/keys.mjs status
//   node scripts/keys.mjs add-auto                      # auto-unlock key in GA_KEYRING_DIR
//   node scripts/keys.mjs add-recovery                  # prints a NEW recovery code once (old one stops working)
//   node scripts/keys.mjs add-passphrase [label]        # reads the passphrase from stdin
//   node scripts/keys.mjs add-kms azure-kv <keyId>      # https://<vault>.vault.azure.net/keys/<name>
//   node scripts/keys.mjs add-kms aws-kms  <keyArn>     # arn:aws:kms:<region>:<acct>:key/<id>
//   node scripts/keys.mjs add-kms gcp-kms  <keyName>    # projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>
//   node scripts/keys.mjs remove <slotId|type>
//
// The keystore must be unlockable unattended to change it (GA_MASTER_SECRET, an auto key or cloud KMS),
// or set GA_UNLOCK (passphrase / recovery code) for this one command.
// Environment: GA_DATA_DIR (default ./data), GA_KEYRING_DIR (default ./keyring), GA_MASTER_SECRET[_FILE].
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as KS from '../src/keystore.js';
import { openDb, audit, closeDb } from '../src/db.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dataDir = path.resolve(process.env.GA_DATA_DIR || path.join(ROOT, 'data'));
const keyringDir = path.resolve(process.env.GA_KEYRING_DIR || path.join(ROOT, 'keyring'));
const f = process.env.GA_MASTER_SECRET_FILE;
const masterSecret = process.env.GA_MASTER_SECRET || (f && fs.existsSync(f) ? fs.readFileSync(f, 'utf8').trim() : '') || null;
const [cmd, a1, a2] = process.argv.slice(2);
const die = (m) => { console.error('Error: ' + m); process.exit(1); };
const readStdin = async () => { let s = ''; for await (const c of process.stdin) s += c; return s.replace(/\r?\n$/, ''); };

if (!cmd || cmd === 'help' || cmd === '--help') { console.log(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 16).map((l) => l.replace(/^\/\/ ?/, '')).join('\n')); process.exit(0); }
if (!fs.existsSync(path.join(dataDir, 'keys.sealed.json')) && cmd !== 'status') die(`no keystore in ${dataDir} — start GuardianAngel once first`);

const init = await KS.initVault({ dataDir, keyringDir, masterSecret });
if (!init.unlocked && process.env.GA_UNLOCK) KS.unlock(process.env.GA_UNLOCK);
if (!KS.isUnlocked()) die('the keystore is locked here. Provide GA_MASTER_SECRET, mount the keyring, grant cloud KMS access, or set GA_UNLOCK for this command.\n' + (init.attempts || []).map((x) => `  - ${x.slot}: ${x.error}`).join('\n'));
if (init.migrated) console.log('Migrated the keystore from the single-secret format to key slots (old file kept as keys.sealed.json.v1.bak).');
openDb(dataDir);
const log = (action, detail) => audit('cli:' + (process.env.USER || process.env.USERNAME || 'operator'), action, KS.status().kid, detail);

const print = () => {
  const s = KS.status();
  console.log(`Keystore ${s.kid} — unlocked by: ${s.unlockedBy}`);
  for (const x of s.slots) console.log(`  ${x.id}  ${x.type.padEnd(10)} ${x.label || ''} ${x.ref || ''}`.trimEnd());
  if (!s.slots.some((x) => x.type === 'recovery')) console.log('  ! no recovery kit — run: node scripts/keys.mjs add-recovery');
  if (s.slots.some((x) => x.type === 'auto') && s.autoBesideData) console.log('  ! auto key is inside the data directory — set GA_KEYRING_DIR to a separate volume');
};

try {
  if (cmd === 'status') print();
  else if (cmd === 'add-auto') { await KS.addSlot({ type: 'auto' }); log('keystore.slot_added', { type: 'auto', via: 'cli' }); console.log(`Auto-unlock key written to ${keyringDir}.`); print(); }
  else if (cmd === 'add-recovery') {
    const r = await KS.addSlot({ type: 'recovery' }); log('keystore.slot_added', { type: 'recovery', via: 'cli' });
    console.log(`\nRecovery code for keystore ${r.kid} (shown once — store it offline):\n\n    ${r.recoveryCode}\n`);
  } else if (cmd === 'add-passphrase') {
    if (process.stdin.isTTY) console.error('Type the passphrase (16+ characters) and press Ctrl-D:');
    await KS.addSlot({ type: 'passphrase', label: a1 || 'passphrase', passphrase: await readStdin() }); log('keystore.slot_added', { type: 'passphrase', label: a1 || '', via: 'cli' }); print();
  } else if (cmd === 'add-kms') {
    const body = a1 === 'gcp-kms' ? { type: a1, name: a2 } : { type: a1, keyId: a2 };
    await KS.addSlot(body); log('keystore.slot_added', { type: a1, ref: a2, via: 'cli' }); print();
  } else if (cmd === 'remove') {
    const s = KS.status().slots.find((x) => x.id === a1) || KS.status().slots.find((x) => x.type === a1);
    if (!s) die('no such slot'); const r = KS.removeSlot(s.id); log('keystore.slot_removed', { ...r, id: s.id, via: 'cli' }); print();
  } else die(`unknown command "${cmd}" (try --help)`);
} catch (e) { die(e.message); } finally { closeDb(); }
